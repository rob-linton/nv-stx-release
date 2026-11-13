//! The `internal.auz.session_resolve` result body: a `FOUND` round trip, the one `NOT_FOUND` encoding (written out by
//! hand), and the decoder's refusals.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

const C: [u8; 16] = [0x09; 16];

fn found() -> ResolvedSession {
    let cluster = ClusterId::from_bytes(C).unwrap();
    ResolvedSession {
        record: ClusterSessionView {
            session_id: CredentialId::from_bytes([0x28; 16]).unwrap(),
            principal_id: PrincipalId::from_bytes([0xA1; 16]).unwrap(),
            authority: AuthorityScope::Cluster(cluster),
            audience: Audience::ClusterMgmt(cluster),
            assurance: Assurance::new(2, 3).unwrap(),
            auth_time_ms: 1_000,
            principal_state_generation: PrincipalStateGeneration::new(3).unwrap(),
            access_hash: TokenHash::from_bytes([0x5A; 32]),
            access_expires_at_ms: 2_000,
            idle_expires_at_ms: 3_000,
            absolute_expires_at_ms: 4_000,
            state: SessionState::Revoked {
                reason: RevokeReason::Administrative,
            },
            restriction: Restriction::None,
        },
        standing: Some(ClusterStanding {
            state_generation: PrincipalStateGeneration::new(3).unwrap(),
        }),
    }
}

/// ALLOW: a `FOUND` body decodes to the same view, standing and cluster; no standing travels as 0 and comes back `None`.
#[test]
fn a_found_body_round_trips() {
    let cluster = ClusterId::from_bytes(C).unwrap();
    let f = found();
    let (back, c) = decode(&encode_found(&f, cluster)).unwrap().unwrap();
    assert_eq!(c, cluster);
    assert_eq!(back.record, f.record);
    assert_eq!(back.standing, f.standing);
    let mut none = found();
    none.standing = None;
    let (back, _) = decode(&encode_found(&none, cluster)).unwrap().unwrap();
    assert_eq!(back.standing, None);
}

/// The one miss encoding is `08 02`, and it decodes as `None`.
#[test]
fn not_found_is_one_encoding() {
    assert_eq!(encode_not_found(), vec![0x08, 0x02]);
    let by_struct = SessionResolveResult {
        outcome: SessionResolveOutcome::NotFound as i32,
        ..Default::default()
    }
    .encode_to_vec();
    assert_eq!(by_struct, NOT_FOUND.to_vec());
    assert!(decode(&NOT_FOUND).unwrap().is_none());
}

/// DENY: an empty body (unset outcome), an unknown outcome, a `FOUND` without its session or with a short cluster, a
/// restricted or unknown-state row, and a `NOT_FOUND` carrying anything.
#[test]
fn the_decoder_refuses_what_it_cannot_represent() {
    let cluster = ClusterId::from_bytes(C).unwrap();
    assert_eq!(decode(&[]).unwrap_err(), MalformedResult);
    assert_eq!(decode(&[0x08, 0x07]).unwrap_err(), MalformedResult);
    let mut r = SessionResolveResult::decode(encode_found(&found(), cluster).as_slice()).unwrap();
    let mut no_session = r.clone();
    no_session.session = None;
    assert!(decode(&no_session.encode_to_vec()).is_err());
    let mut short = r.clone();
    short.cluster_id.pop();
    assert!(decode(&short.encode_to_vec()).is_err());
    let mut restricted = r.clone();
    restricted.session.as_mut().unwrap().restriction = 1;
    assert!(decode(&restricted.encode_to_vec()).is_err());
    let mut state = r.clone();
    state.session.as_mut().unwrap().state = 9;
    assert!(decode(&state.encode_to_vec()).is_err());
    r.outcome = SessionResolveOutcome::NotFound as i32;
    assert!(
        decode(&r.encode_to_vec()).is_err(),
        "a NOT_FOUND carrying a session"
    );
}

/// No `Debug` prints the access hash.
#[test]
fn debug_never_prints_the_hash() {
    let cluster = ClusterId::from_bytes(C).unwrap();
    let r = SessionResolveResult::decode(encode_found(&found(), cluster).as_slice()).unwrap();
    let shown = format!("{r:?}");
    assert!(!shown.contains("90, 90"), "{shown}");
    assert!(!shown.to_lowercase().contains("5a5a"), "{shown}");
}
