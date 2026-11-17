//! The account lookup and session issue bodies: round trips, the one-encoding miss and refusal (written out by hand),
//! the probe, the decoder's refusals, and no verifier, token hash or login name in any `Debug`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

const PHC: &str = "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA";

fn found_body() -> AccountLookupResult {
    AccountLookupResult {
        outcome: AccountLookupOutcome::Found as i32,
        credential_id: vec![0x25; 16],
        principal_id: vec![0x04; 16],
        realm_id: vec![0x71; 16],
        verifier: PHC.to_owned(),
        generation: 2,
        must_change: false,
        state: 1,
        principal_kind: 1,
        home_tenant_id: vec![0x61; 16],
        principal_state: 1,
        principal_state_generation: 5,
    }
}

/// ALLOW: a FOUND lookup decodes whole. The NOT_FOUND body is exactly `08 02`, whatever the miss.
#[test]
fn s118_lookup_round_trips_and_every_miss_is_one_encoding() {
    let got = decode_lookup(&found_body().encode_to_vec())
        .unwrap()
        .unwrap();
    assert_eq!(got.verifier.as_str(), PHC);
    assert_eq!(
        (got.generation, got.home, got.principal_state_generation),
        (2, Some([0x61; 16]), 5)
    );
    assert_eq!(encode_lookup_not_found(), vec![0x08, 0x02]);
    assert!(decode_lookup(&encode_lookup_not_found()).unwrap().is_none());
}

/// ALLOW: the encoders each side uses decode on the other side whole: a FOUND from a decoded account, a lookup request,
/// a real issue request.
#[test]
fn s118_the_encoders_round_trip_through_the_other_sides_decoders() {
    let a = decode_lookup(&found_body().encode_to_vec())
        .unwrap()
        .unwrap();
    let again = decode_lookup(&encode_lookup_found(&a)).unwrap().unwrap();
    assert_eq!(again.verifier.as_str(), PHC);
    assert_eq!(
        (again.credential_id, again.principal_id, again.home),
        (a.credential_id, a.principal_id, a.home)
    );
    assert_eq!(encode_lookup_found(&a), found_body().encode_to_vec());
    let (realm, login) =
        decode_lookup_request(&encode_lookup_request(&[0x71; 16], "root")).unwrap();
    assert_eq!((realm, login.as_str()), ([0x71; 16], "root"));
    let input = IssueInput {
        realm_id: [0x71; 16],
        principal_id: [0x04; 16],
        credential_id: [0x25; 16],
        credential_generation: 2,
        home: None,
        token_hash: [0xAB; 32],
    };
    let IssueAsk::Issue(back) = decode_issue_request(&encode_issue_request(&input)).unwrap() else {
        panic!("a real issue decoded as a probe");
    };
    assert_eq!(
        (back.principal_id, back.home, back.token_hash),
        ([0x04; 16], None, [0xAB; 32])
    );
}

/// DENY: an unset outcome, a NOT_FOUND carrying a field, a FOUND with an empty or over-long verifier, generation 0, a
/// state outside 1..=3, a principal kind outside 1..=6, a zero id or a short home.
#[test]
fn s118_lookup_decoder_refuses_a_malformed_body() {
    let mut cases = vec![AccountLookupResult::default()];
    let mut nf = AccountLookupResult {
        outcome: AccountLookupOutcome::NotFound as i32,
        ..AccountLookupResult::default()
    };
    nf.verifier = PHC.to_owned();
    cases.push(nf);
    for f in [
        (|r: &mut AccountLookupResult| r.verifier.clear()) as fn(&mut AccountLookupResult),
        |r| r.verifier = "x".repeat(129),
        |r| r.generation = 0,
        |r| r.state = 4,
        |r| r.principal_kind = 7,
        |r| r.principal_state = 0,
        |r| r.principal_state_generation = 0,
        |r| r.credential_id = vec![0; 16],
        |r| r.principal_id = vec![1; 15],
        |r| r.home_tenant_id = vec![1; 8],
    ] {
        let mut r = found_body();
        f(&mut r);
        cases.push(r);
    }
    for c in cases {
        assert_eq!(
            decode_lookup(&c.encode_to_vec()).unwrap_err(),
            MalformedBody,
            "{c:?}"
        );
    }
}

/// SEAM-14 INV-AUZ-42 (#2308 review L1): no Debug of a lookup result, a decoded account or a request prints the
/// verifier, the token hash or the login name.
#[test]
fn s118_no_debug_prints_a_verifier_token_hash_or_login() {
    let r = found_body();
    let decoded = decode_lookup(&r.encode_to_vec()).unwrap().unwrap();
    let rq = AccountLookupRequest {
        realm_id: vec![0x71; 16],
        login: "tenant-root".to_owned(),
    };
    let issue = SessionIssueRequest {
        probe: false,
        realm_id: vec![0x71; 16],
        principal_id: vec![0x04; 16],
        credential_id: vec![0x25; 16],
        credential_generation: 2,
        home_tenant_id: Vec::new(),
        token_hash: vec![0xAB; 32],
    };
    let printed = format!("{r:?} {decoded:?} {rq:?} {issue:?}");
    assert!(!printed.contains("argon2"), "{printed}");
    assert!(!printed.contains("c2FsdHNhbHQ"), "{printed}");
    assert!(!printed.contains("tenant-root"), "{printed}");
    assert!(!printed.contains("171, 171"), "{printed}");
    assert!(!printed.to_lowercase().contains("abab"), "{printed}");
}

/// ALLOW: an ISSUED body round trips; REFUSED is exactly `08 02`. DENY: a REFUSED with a field, an unset outcome, an
/// ISSUED with a zero session id or out-of-order deadlines.
#[test]
fn s118_issue_result_round_trips_and_refuses_a_malformed_body() {
    let s = IssuedSession {
        session_id: [0x28; 16],
        principal_state_generation: 5,
        auth_time_ms: 1_000,
        access_expires_at_ms: 3_601_000,
        idle_expires_at_ms: 3_601_000,
        absolute_expires_at_ms: 3_601_000,
        cluster_id: [0x09; 16],
        replayed: false,
    };
    assert_eq!(decode_issue(&encode_issued(&s)).unwrap(), Some(s));
    assert_eq!(encode_issue_refused(), vec![0x08, 0x02]);
    assert_eq!(decode_issue(&encode_issue_refused()).unwrap(), None);
    let bad = [
        SessionIssueResult::default(),
        SessionIssueResult {
            outcome: SessionIssueOutcome::Refused as i32,
            replayed: true,
            ..SessionIssueResult::default()
        },
        SessionIssueResult {
            session_id: vec![0; 16],
            ..SessionIssueResult::decode(encode_issued(&s).as_slice()).unwrap()
        },
        SessionIssueResult {
            access_expires_at_ms: 999,
            ..SessionIssueResult::decode(encode_issued(&s).as_slice()).unwrap()
        },
        SessionIssueResult {
            idle_expires_at_ms: 3_601_001,
            ..SessionIssueResult::decode(encode_issued(&s).as_slice()).unwrap()
        },
    ];
    for b in bad {
        assert_eq!(decode_issue(&b.encode_to_vec()).unwrap_err(), MalformedBody);
    }
}

/// ALLOW: the probe decodes as a probe, a real issue whole. DENY: a probe carrying any other field, an issue with
/// generation 0, a short hash, a zero id.
#[test]
fn s118_issue_request_probe_and_issue() {
    assert!(matches!(
        decode_issue_request(&encode_probe()).unwrap(),
        IssueAsk::Probe
    ));
    let real = SessionIssueRequest {
        probe: false,
        realm_id: vec![0x71; 16],
        principal_id: vec![0x04; 16],
        credential_id: vec![0x25; 16],
        credential_generation: 2,
        home_tenant_id: vec![0x61; 16],
        token_hash: vec![0xAB; 32],
    };
    let IssueAsk::Issue(i) = decode_issue_request(&real.encode_to_vec()).unwrap() else {
        panic!("a real issue decoded as a probe");
    };
    assert_eq!(
        (i.credential_generation, i.home, i.token_hash),
        (2, Some([0x61; 16]), [0xAB; 32])
    );
    let bad = [
        SessionIssueRequest {
            probe: true,
            token_hash: vec![0xAB; 32],
            ..SessionIssueRequest::default()
        },
        SessionIssueRequest {
            credential_generation: 0,
            ..real.clone()
        },
        SessionIssueRequest {
            token_hash: vec![0xAB; 31],
            ..real.clone()
        },
        SessionIssueRequest {
            principal_id: vec![0; 16],
            ..real.clone()
        },
    ];
    for b in bad {
        assert!(decode_issue_request(&b.encode_to_vec()).is_err());
    }
    let (realm, login) = decode_lookup_request(
        &AccountLookupRequest {
            realm_id: vec![0x71; 16],
            login: "root".to_owned(),
        }
        .encode_to_vec(),
    )
    .unwrap();
    assert_eq!((realm, login.as_str()), ([0x71; 16], "root"));
    assert!(
        decode_lookup_request(
            &AccountLookupRequest {
                realm_id: vec![0x71; 16],
                login: String::new(),
            }
            .encode_to_vec()
        )
        .is_err()
    );
}

/// (S1.18 wiring) The realm confirm body: the bytes written out by hand (field 1 then field 2, 16 bytes each) round
/// trip; an empty body, a zero or short ID, an unknown field and a non-canonical encoding are refused.
#[test]
fn s118_realm_confirm_body_round_trips_and_refuses_a_malformed_one() {
    let mut want = vec![0x0A, 0x10];
    want.extend_from_slice(&[0x71; 16]);
    want.extend_from_slice(&[0x12, 0x10]);
    want.extend_from_slice(&[0x09; 16]);
    let body = encode_realm_confirmed(&[0x71; 16], &[0x09; 16]);
    assert_eq!(body, want);
    assert_eq!(
        decode_realm_confirmed(&body).unwrap(),
        ([0x71; 16], [0x09; 16])
    );
    let mut unknown = want.clone();
    unknown.extend_from_slice(&[0x18, 0x01]);
    let mut reordered = want[18..].to_vec();
    reordered.extend_from_slice(&want[..18]);
    for (what, b) in [
        ("empty", Vec::new()),
        ("garbage", vec![0xFF; 7]),
        ("an unknown field", unknown),
        ("fields out of order", reordered),
        (
            "a zero realm",
            encode_realm_confirmed(&[0; 16], &[0x09; 16]),
        ),
        (
            "a zero cluster",
            encode_realm_confirmed(&[0x71; 16], &[0; 16]),
        ),
        (
            "a short cluster",
            RealmConfirmResult {
                realm_id: vec![0x71; 16],
                cluster_id: vec![0x09; 15],
            }
            .encode_to_vec(),
        ),
    ] {
        assert_eq!(decode_realm_confirmed(&b), Err(MalformedBody), "{what}");
    }
}

/// S4.21 cluster logout. ALLOW: a revoke request round-trips its hash and session ID, and each result outcome
/// round-trips. DENY (nv-stx5's condition 5): a request carrying a token (as an extra field), any unknown field, the
/// fields out of order or repeated, a hash that is not 32 bytes, a zero or short session ID, an empty body; a result
/// with an unset or unknown outcome, or an extra field. Neither request type's Debug prints the hash.
#[test]
fn s421_revoke_bodies_are_the_hash_and_session_only() {
    let (hash, sid) = ([0x5A; 32], [0x28; 16]);
    let want = encode_revoke_request(&hash, &sid);
    let ask = decode_revoke_request(&want).unwrap();
    assert_eq!((ask.token_hash, ask.session_id), (hash, sid));
    assert_eq!(format!("{ask:?}"), "RevokeAsk { .. }");
    assert_eq!(
        format!(
            "{:?}",
            SessionRevokeRequest::decode(want.as_slice()).unwrap()
        ),
        "SessionRevokeRequest { .. }"
    );
    // a token appended as field 3 (a string), the shape a careless client would send
    let mut with_token = want.clone();
    let token = b"nvx1a_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    with_token.push(0x1A);
    with_token.push(u8::try_from(token.len()).unwrap());
    with_token.extend_from_slice(token);
    let mut unknown = want.clone();
    unknown.extend_from_slice(&[0x20, 0x01]);
    let mut reordered = want[34..].to_vec();
    reordered.extend_from_slice(&want[..34]);
    let mut repeated = want.clone();
    repeated.extend_from_slice(&want[34..]);
    for (what, b) in [
        ("empty", Vec::new()),
        ("a token field", with_token),
        ("an unknown field", unknown),
        ("fields out of order", reordered),
        ("a repeated field", repeated),
        (
            "a short hash",
            SessionRevokeRequest {
                token_hash: vec![0x5A; 31],
                session_id: sid.to_vec(),
            }
            .encode_to_vec(),
        ),
        ("a zero session", encode_revoke_request(&hash, &[0; 16])),
        (
            "a short session",
            SessionRevokeRequest {
                token_hash: hash.to_vec(),
                session_id: vec![0x28; 15],
            }
            .encode_to_vec(),
        ),
        (
            "no session",
            SessionRevokeRequest {
                token_hash: hash.to_vec(),
                session_id: Vec::new(),
            }
            .encode_to_vec(),
        ),
    ] {
        assert!(decode_revoke_request(&b).is_err(), "{what}");
    }
    for o in [Revoked::Revoked, Revoked::AlreadyRevoked, Revoked::Refused] {
        assert_eq!(decode_revoke_result(&encode_revoke_result(o)), Ok(o));
    }
    let mut extra = encode_revoke_result(Revoked::Revoked);
    extra.extend_from_slice(&[0x10, 0x01]);
    for (what, b) in [
        ("unset", Vec::new()),
        (
            "unknown",
            SessionRevokeResult { outcome: 9 }.encode_to_vec(),
        ),
        ("an extra field", extra),
    ] {
        assert_eq!(decode_revoke_result(&b), Err(MalformedBody), "{what}");
    }
}
