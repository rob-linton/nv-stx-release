#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::Cell;

use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{ClusterId, CredentialId, NodeId, PrincipalId, RealmId};

use super::*;
use crate::session::{Assurance, RevokeReason};
use crate::token::IssuedToken;

const T0: u64 = 1_800_000_000_000; // auth time, Unix ms
const NOW: u64 = T0 + 10 * MINUTE_MS;

fn cluster(b: u8) -> ClusterId {
    ClusterId::from_bytes([b; 16]).unwrap()
}

fn cgen(n: u64) -> CredentialGeneration {
    CredentialGeneration::new(n).unwrap()
}

/// Trusted time at a fixed reading, or none.
struct At(Option<u64>);
impl Clock for At {
    fn now_ms(&self) -> Option<u64> {
        self.0
    }
}

/// An active cluster-9 session for `tok`, issued at T0 with the §3.7 defaults (access 15 min, idle 60 min, absolute
/// 12 h), principal at credential generation 3 and policy generation 7.
fn record(tok: &IssuedToken) -> SessionRecord {
    SessionRecord {
        session_id: CredentialId::from_bytes([0x51; 16]).unwrap(),
        principal_id: PrincipalId::from_bytes([0xa1; 16]).unwrap(),
        authority: AuthorityScope::Cluster(cluster(9)),
        audience: Audience::ClusterMgmt(cluster(9)),
        realm: RealmId::from_bytes([0x71; 16]).unwrap(),
        provider: None,
        assurance: Assurance::new(1, 0).unwrap(),
        auth_time_ms: T0,
        mapped_groups: vec![],
        session_generation: cgen(3),
        policy_generation: 7,
        access_hash: tok.hash(),
        access_expires_at_ms: T0 + 15 * MINUTE_MS,
        refresh_hash: None,
        refresh_seq: 0,
        prior_refresh: vec![],
        idle_expires_at_ms: T0 + 60 * MINUTE_MS,
        absolute_expires_at_ms: T0 + 12 * HOUR_MS,
        last_used_ms: T0,
        boot_id: [0; 16],
        rev: 1,
        state: SessionState::Active,
        restriction: Restriction::None,
    }
}

fn standing() -> Option<PrincipalStanding> {
    Some(PrincipalStanding {
        credential_generation: cgen(3),
        policy_generation: 7,
    })
}

/// Verifies `presented` at `now` against a store holding `found` for storage's `cluster`; also answers how often the
/// lookup ran.
fn verify(
    presented: &str,
    now: Option<u64>,
    found: Result<Option<ResolvedSession>, StoreError>,
    cluster: ClusterId,
) -> (Result<VerifiedSession, AuthError>, u32) {
    let calls = Cell::new(0);
    let mut answer = Some(found);
    let mut resolve = |_: &TokenHash| {
        calls.set(calls.get() + 1);
        answer.take().unwrap().map(|o| o.map(|r| (r, cluster)))
    };
    let r = verify_cluster_access(presented, &At(now), &mut resolve);
    (r, calls.get())
}

fn ok(rec: SessionRecord) -> Result<Option<ResolvedSession>, StoreError> {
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
    // one millisecond before each deadline still verifies
    let edge = T0 + 15 * MINUTE_MS - 1;
    assert!(
        verify(tok.text(), Some(edge), ok(record(&tok)), cluster(9))
            .0
            .is_ok()
    );
}

/// DENY: no trusted time answers AUZ_TIME_UNTRUSTED (503, retryable) before any lookup, for a good token and a bad
/// one alike (SEAM-14 §3.7 L721, §3.8 placement; nv-stx7's ruling).
#[test]
fn deny_untrusted_time_refuses_before_any_lookup() {
    let tok = token::issue(TokenKind::Access).unwrap();
    let (r, calls) = verify(tok.text(), None, ok(record(&tok)), cluster(9));
    assert_eq!(r.unwrap_err(), AuthError::TimeUntrusted);
    assert_eq!(calls, 0, "the lookup never ran");
    // a malformed token is refused first, as an unknown one, still with no lookup
    let (r, calls) = verify("nvx1a_short", None, ok(record(&tok)), cluster(9));
    assert_eq!(r.unwrap_err(), AuthError::TokenInvalid);
    assert_eq!(calls, 0);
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
    assert_eq!(r.unwrap_err(), AuthError::TokenExpired);
    // idle: an access token that would still be valid, but the idle deadline is now
    let mut rec = record(&tok);
    rec.access_expires_at_ms = T0 + 59 * MINUTE_MS;
    rec.idle_expires_at_ms = T0 + 30 * MINUTE_MS;
    let (r, _) = verify(tok.text(), Some(T0 + 30 * MINUTE_MS), ok(rec), cluster(9));
    assert_eq!(r.unwrap_err(), AuthError::TokenExpired);
    // absolute: a session refreshed near its end, idle and access ahead of now, absolute reached
    let mut rec = record(&tok);
    let end = T0 + 12 * HOUR_MS;
    rec.last_used_ms = end - 10 * MINUTE_MS;
    rec.access_expires_at_ms = end;
    rec.idle_expires_at_ms = end;
    let (r, _) = verify(tok.text(), Some(end), ok(rec.clone()), cluster(9));
    assert_eq!(r.unwrap_err(), AuthError::TokenExpired);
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
    assert_eq!(r.unwrap_err(), AuthError::TokenInvalid);
    let node = NodeId::from_bytes([0x31; 16]).unwrap();
    let edits: [fn(&mut SessionRecord, NodeId); 4] = [
        |r, n| r.audience = Audience::NodeMgmt(n),
        |r, n| r.audience = Audience::Recovery(n),
        |r, n| r.authority = AuthorityScope::Node(n),
        |r, _| r.access_hash = TokenHash::of("nvx1a_another"),
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut rec = record(&tok);
        edit(&mut rec, node);
        let (r, _) = verify(tok.text(), Some(NOW), ok(rec), cluster(9));
        assert_eq!(r.unwrap_err(), AuthError::TokenInvalid, "edit {i}");
    }
    // a refresh token is never an access token
    let refresh = token::issue(TokenKind::Refresh).unwrap();
    let (r, calls) = verify(refresh.text(), Some(NOW), ok(record(&tok)), cluster(9));
    assert_eq!(r.unwrap_err(), AuthError::TokenInvalid);
    assert_eq!(calls, 0);
}

/// DENY: a record claiming more than §3.7's cluster maxima is malformed and refused, never clamped (nv-stx7's ruling):
/// absolute over 24 h, idle window over 4 h, access life over 60 min, or a restricted session.
#[test]
fn deny_a_record_over_the_cluster_maxima() {
    let tok = token::issue(TokenKind::Access).unwrap();
    let edits: [fn(&mut SessionRecord); 4] = [
        |r| r.absolute_expires_at_ms = T0 + 24 * HOUR_MS + 1,
        // the idle and access windows count from now, never from last_used_ms (nv-stx5's ruling)
        |r| r.idle_expires_at_ms = NOW + 4 * HOUR_MS + 1,
        |r| r.access_expires_at_ms = NOW + 60 * MINUTE_MS + 1,
        |r| r.restriction = Restriction::HostMaintenance,
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut rec = record(&tok);
        edit(&mut rec);
        let (r, _) = verify(tok.text(), Some(NOW), ok(rec), cluster(9));
        assert_eq!(r.unwrap_err(), AuthError::TokenInvalid, "edit {i}");
    }
    // PRESERVE: exactly at each maximum verifies
    let mut rec = record(&tok);
    rec.absolute_expires_at_ms = T0 + 24 * HOUR_MS;
    rec.idle_expires_at_ms = NOW + 4 * HOUR_MS;
    rec.access_expires_at_ms = NOW + 60 * MINUTE_MS;
    assert!(
        verify(tok.text(), Some(NOW), ok(rec.clone()), cluster(9))
            .0
            .is_ok()
    );
    // a stale last_used_ms changes nothing: it is never read as fresh
    rec.last_used_ms = 0;
    assert!(verify(tok.text(), Some(NOW), ok(rec), cluster(9)).0.is_ok());
}

/// DENY: a revoked session is AUZ_SESSION_REVOKED; an expired one AUZ_TOKEN_EXPIRED. A disabled principal (absent
/// standing) whose session is still inside its access deadline, and a principal whose credential or policy
/// generation moved, answer AUZ_TOKEN_INVALID like an unknown token (nv-stx5's SEAM-03 ruling: no existence oracle).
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
        AuthError::SessionRevoked
    );
    let mut rec = record(&tok);
    rec.state = SessionState::Expired;
    assert_eq!(
        verify(tok.text(), Some(NOW), ok(rec), cluster(9))
            .0
            .unwrap_err(),
        AuthError::TokenExpired
    );
    for (why, s) in [
        ("disabled", None),
        (
            "credential generation moved",
            Some(PrincipalStanding {
                credential_generation: cgen(4),
                policy_generation: 7,
            }),
        ),
        (
            "policy generation moved",
            Some(PrincipalStanding {
                credential_generation: cgen(3),
                policy_generation: 8,
            }),
        ),
    ] {
        let found = Ok(Some(ResolvedSession {
            record: record(&tok),
            standing: s,
        }));
        assert_eq!(
            verify(tok.text(), Some(NOW), found, cluster(9))
                .0
                .unwrap_err(),
            AuthError::TokenInvalid,
            "{why}"
        );
    }
}

/// DENY: an unknown token is AUZ_TOKEN_INVALID; a store that cannot be read is AUZ_DEPENDENCY_UNAVAILABLE (503), never
/// a 401 that would send the client to log in again.
#[test]
fn deny_unknown_token_and_unreadable_store() {
    let tok = token::issue(TokenKind::Access).unwrap();
    let (r, calls) = verify(tok.text(), Some(NOW), Ok(None), cluster(9));
    assert_eq!(r.unwrap_err(), AuthError::TokenInvalid);
    assert_eq!(calls, 1);
    let (r, _) = verify(
        tok.text(),
        Some(NOW),
        Err(StoreError::Unavailable),
        cluster(9),
    );
    assert_eq!(r.unwrap_err(), AuthError::DependencyUnavailable);
}
