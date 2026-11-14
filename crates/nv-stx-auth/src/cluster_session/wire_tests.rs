//! The `internal.auz.session_resolve` result body: a `FOUND` round trip, the `NOT_FOUND` encoding (written out by
//! hand), storage's time in both, and the decoder's refusals.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

const C: [u8; 16] = [0x09; 16];

/// A qualified reading: `[1_000, 1_250]` ms.
const AT: ServedTime = ServedTime {
    lower_ms: 1_000,
    upper_ms: 1_250,
    quality: QUALITY_QUALIFIED,
};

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

/// ALLOW: a `FOUND` body decodes to the same view, standing, cluster and time; no standing travels as 0 and comes back
/// `None`.
#[test]
fn a_found_body_round_trips() {
    let cluster = ClusterId::from_bytes(C).unwrap();
    let f = found();
    let d = decode(&encode_found(&f, cluster, &AT)).unwrap();
    assert_eq!(d.time, Some(AT));
    let (back, c) = d.found.unwrap();
    assert_eq!(c, cluster);
    assert_eq!(back.record, f.record);
    assert_eq!(back.standing, f.standing);
    let mut none = found();
    none.standing = None;
    let (back, _) = decode(&encode_found(&none, cluster, &AT))
        .unwrap()
        .found
        .unwrap();
    assert_eq!(back.standing, None);
}

/// The miss encoding is the outcome and the time, nothing else (written out by hand), and decodes as a miss with that
/// time; at one instant every miss is the same bytes, and the bytes depend on the time alone.
#[test]
fn not_found_is_one_encoding_at_one_instant() {
    // 08 02 (outcome NOT_FOUND), 2a 08 (field 5, 8 bytes): 08 e8 07 (lower 1000) 10 e2 09 (upper 1250) 18 01 (quality 1)
    let want = vec![
        0x08, 0x02, 0x2a, 0x08, 0x08, 0xe8, 0x07, 0x10, 0xe2, 0x09, 0x18, 0x01,
    ];
    assert_eq!(encode_not_found(&AT), want);
    assert_eq!(encode_not_found(&AT), encode_not_found(&AT));
    let d = decode(&want).unwrap();
    assert!(d.found.is_none());
    assert_eq!(d.time, Some(AT));
    let later = ServedTime {
        upper_ms: 1_251,
        ..AT
    };
    assert_ne!(encode_not_found(&later), want, "the time is in the bytes");
}

/// An answer without the time (an older storage) decodes with `time: None`, for both outcomes: the agent answers it
/// `AUZ_TIME_UNTRUSTED`, never as trusted.
#[test]
fn an_answer_without_time_decodes_as_no_time() {
    let cluster = ClusterId::from_bytes(C).unwrap();
    assert_eq!(decode(&[0x08, 0x02]).unwrap().time, None);
    let mut r =
        SessionResolveResult::decode(encode_found(&found(), cluster, &AT).as_slice()).unwrap();
    r.time = None;
    let d = decode(&r.encode_to_vec()).unwrap();
    assert_eq!(d.time, None);
    assert!(d.found.is_some());
}

/// DENY: an empty body (unset outcome), an unknown outcome, a `FOUND` without its session or with a short cluster, a
/// restricted or unknown-state row, a `NOT_FOUND` carrying anything but the time, and a time whose `upper_ms` is 0 or
/// below `lower_ms`.
#[test]
fn the_decoder_refuses_what_it_cannot_represent() {
    let cluster = ClusterId::from_bytes(C).unwrap();
    assert_eq!(decode(&[]).unwrap_err(), MalformedResult);
    assert_eq!(decode(&[0x08, 0x07]).unwrap_err(), MalformedResult);
    let mut r =
        SessionResolveResult::decode(encode_found(&found(), cluster, &AT).as_slice()).unwrap();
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
    for (lower_ms, upper_ms) in [(0, 0), (1_251, 1_250)] {
        let mut bad = r.clone();
        bad.time = Some(QualifiedTimeWire {
            lower_ms,
            upper_ms,
            quality: QUALITY_QUALIFIED,
        });
        assert!(
            decode(&bad.encode_to_vec()).is_err(),
            "{lower_ms}..{upper_ms}"
        );
    }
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
    let r = SessionResolveResult::decode(encode_found(&found(), cluster, &AT).as_slice()).unwrap();
    let shown = format!("{r:?}");
    assert!(!shown.contains("90, 90"), "{shown}");
    assert!(!shown.to_lowercase().contains("5a5a"), "{shown}");
}
