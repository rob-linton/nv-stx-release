#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use super::*;

fn id16(tag: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0] = 0x40;
    b[15] = tag;
    b
}

fn target() -> PendingTarget {
    PendingTarget {
        console_url: "https://c.test/e".to_owned(),
        console_identity: "c.test".to_owned(),
        console_pin: ConsolePin {
            trust: TrustRef::Provisioned,
            spki_sha256: None,
        },
        card_ceiling: ActionGroup::DEFAULT_CEILING.to_vec(),
        channel_enabled: true,
    }
}

fn binding_id() -> ConsoleBindingId {
    ConsoleBindingId::from_bytes(id16(0x1A)).unwrap()
}

/// PRESERVE: the reservation record is pending with g = floor + 1 and the floor and clamps it was given, and it
/// round-trips through the codec.
#[test]
fn pending_binding_reserves_floor_plus_one_and_round_trips() {
    for floor in [0, 1, 41, u64::MAX - 1] {
        let b = pending_binding(binding_id(), target(), floor, Vec::new()).unwrap();
        assert_eq!(b.state, BindingState::Pending);
        assert_eq!(b.binding_generation, floor + 1);
        assert_eq!(b.reservation.as_ref().unwrap().binding_floor, floor);
        assert!(b.established.is_none());
        let bytes = encode_binding(&b).unwrap();
        assert_eq!(decode_binding(&bytes, PAYLOAD_VERSION).unwrap(), b);
    }
}

/// DENY: a floor of u64::MAX has no reservation (the route's DM_GENERATION_OVERFLOW case); nothing is built.
#[test]
fn pending_binding_refuses_a_floor_of_u64_max() {
    let e = pending_binding(binding_id(), target(), u64::MAX, Vec::new()).unwrap_err();
    assert_eq!(e.class(), "Rule");
}

/// DENY: the builder refuses a target the decoder would refuse (http URL, empty identity, unsorted ceiling, a clamp
/// above its bound), so no refused record can be journalled.
#[test]
fn pending_binding_refuses_what_decode_refuses() {
    let mut http = target();
    http.console_url = "http://c.test/e".to_owned();
    let mut empty = target();
    empty.console_identity = String::new();
    let mut unsorted = target();
    unsorted.card_ceiling = vec![ActionGroup::Packages, ActionGroup::Observe];
    for t in [http, empty, unsorted] {
        assert!(matches!(
            pending_binding(binding_id(), t, 0, Vec::new()),
            Err(CodecError::Rule(_))
        ));
    }
    let bad_clamp = RevocationClamp {
        id: id16(1),
        subject: id16(0x10),
        signed_bound: 5,
        clamp: 6,
    };
    assert!(matches!(
        pending_binding(binding_id(), target(), 0, vec![bad_clamp]),
        Err(CodecError::Rule(_))
    ));
    // PRESERVE: the same clamp within its bound is kept
    let ok = RevocationClamp {
        clamp: 5,
        ..bad_clamp
    };
    let b = pending_binding(binding_id(), target(), 0, vec![ok]).unwrap();
    assert_eq!(b.reservation.unwrap().clamps, vec![ok]);
}

/// DENY: encode_binding refuses a pending record whose key 6 is not key 22 + 1 and an active record without its
/// established keys.
#[test]
fn encode_refuses_a_broken_record() {
    let mut b = pending_binding(binding_id(), target(), 3, Vec::new()).unwrap();
    b.binding_generation = 7;
    assert!(matches!(encode_binding(&b), Err(CodecError::Rule(_))));
    let mut active = pending_binding(binding_id(), target(), 3, Vec::new()).unwrap();
    active.state = BindingState::Active;
    active.reservation = None;
    assert!(matches!(encode_binding(&active), Err(CodecError::Rule(_))));
}

/// The floor is the maximum key 6 over every record, removed ones included, and 0 with none.
#[test]
fn binding_floor_is_the_max_key_6_or_zero() {
    assert_eq!(binding_floor([]), 0);
    let a = pending_binding(binding_id(), target(), 0, Vec::new()).unwrap();
    let mut removed = pending_binding(binding_id(), target(), 6, Vec::new()).unwrap();
    removed.state = BindingState::Removed;
    removed.reservation = None;
    let c = pending_binding(binding_id(), target(), 2, Vec::new()).unwrap();
    assert_eq!(binding_floor([&a, &removed, &c]), 7);
}

/// PRESERVE and DENY for the console claim: kind 1 round-trips; rev 0 is refused by the encoder.
#[test]
fn console_claim_round_trips_and_refuses_rev_0() {
    let c = ConsoleClaim {
        kind: ConsoleClaimKind::ConsolePairing,
        claim_id: EnrollmentClaimId::from_bytes(id16(0x1B)).unwrap(),
        binding_id: binding_id(),
        request_id: RequestId::from_bytes(id16(0x16)).unwrap(),
        state: ClaimState::Pending,
        rev: 1,
        sealed: None,
        issued: None,
        cause: None,
    };
    let bytes = encode_console_claim(&c).unwrap();
    assert_eq!(decode_console_claim(&bytes, PAYLOAD_VERSION).unwrap(), c);
    let zero = ConsoleClaim {
        rev: 0,
        ..c.clone()
    };
    assert!(matches!(
        encode_console_claim(&zero),
        Err(CodecError::Rule(_))
    ));
}

/// R-S1/R-S2: an authorized claim with keys 6 and 7 round-trips (ALLOW); the encoder refuses keys 6 and 7 in state
/// 1, their absence in state 2, a key 6 of another length and a key 7 of 0 (DENY).
#[test]
fn an_authorized_claim_carries_keys_6_and_7_exactly() {
    let sealed = SealedSecrets {
        sealed: vec![0xa5; SEALED_LEN],
        seal_key_epoch: 1,
    };
    let c = ConsoleClaim {
        kind: ConsoleClaimKind::ConsolePairing,
        claim_id: EnrollmentClaimId::from_bytes(id16(0x1B)).unwrap(),
        binding_id: binding_id(),
        request_id: RequestId::from_bytes(id16(0x16)).unwrap(),
        state: ClaimState::Authorized,
        rev: 2,
        sealed: Some(sealed.clone()),
        issued: Some(issued()),
        cause: None,
    };
    let bytes = encode_console_claim(&c).unwrap();
    assert_eq!(decode_console_claim(&bytes, PAYLOAD_VERSION).unwrap(), c);
    let pending_with = ConsoleClaim {
        state: ClaimState::Pending,
        ..c.clone()
    };
    let authorized_without = ConsoleClaim {
        sealed: None,
        ..c.clone()
    };
    let short = ConsoleClaim {
        sealed: Some(SealedSecrets {
            sealed: vec![0xa5; SEALED_LEN - 1],
            ..sealed.clone()
        }),
        ..c.clone()
    };
    let epoch0 = ConsoleClaim {
        sealed: Some(SealedSecrets {
            seal_key_epoch: 0,
            ..sealed
        }),
        ..c
    };
    for bad in [pending_with, authorized_without, short, epoch0] {
        assert!(matches!(
            encode_console_claim(&bad),
            Err(CodecError::Rule(_))
        ));
    }
}

fn issued() -> IssuedFacts {
    IssuedFacts {
        expires_at_unix_ms: 1_762_400_900_000,
        console_id: ConsoleId::from_bytes(id16(0xC0)).unwrap(),
        console_role: ConsoleRole::Pdk,
    }
}

fn authorized_claim() -> ConsoleClaim {
    ConsoleClaim {
        kind: ConsoleClaimKind::ConsolePairing,
        claim_id: EnrollmentClaimId::from_bytes(id16(0x1B)).unwrap(),
        binding_id: binding_id(),
        request_id: RequestId::from_bytes(id16(0x16)).unwrap(),
        state: ClaimState::Authorized,
        rev: 2,
        sealed: Some(SealedSecrets {
            sealed: vec![0xa5; SEALED_LEN],
            seal_key_epoch: 1,
        }),
        issued: Some(issued()),
        cause: None,
    }
}

/// OQ-3: keys 8-10 exactly in state 2. ALLOW the authorized claim with them; DENY it without them, with them in state
/// 1, and with key 8 = 0.
#[test]
fn keys_8_to_10_are_present_exactly_in_state_2() {
    let c = authorized_claim();
    assert_eq!(
        decode_console_claim(&encode_console_claim(&c).unwrap(), PAYLOAD_VERSION).unwrap(),
        c
    );
    let without = ConsoleClaim {
        issued: None,
        ..c.clone()
    };
    let pending_with = ConsoleClaim {
        state: ClaimState::Pending,
        sealed: None,
        ..c.clone()
    };
    let zero = ConsoleClaim {
        issued: Some(IssuedFacts {
            expires_at_unix_ms: 0,
            ..issued()
        }),
        ..c
    };
    for bad in [without, pending_with, zero] {
        assert!(matches!(
            encode_console_claim(&bad),
            Err(CodecError::Rule(_))
        ));
    }
}

/// OQ-4: state 3 carries key 11 and nothing sealed. ALLOW every cause round-tripping; DENY state 3 without a cause, a
/// cause in state 2, and state 3 still carrying the seal.
#[test]
fn a_failed_claim_carries_key_11_only() {
    for cause in ClaimCause::ALL {
        let c = ConsoleClaim {
            state: ClaimState::Failed,
            rev: 3,
            sealed: None,
            issued: None,
            cause: Some(cause),
            ..authorized_claim()
        };
        let back =
            decode_console_claim(&encode_console_claim(&c).unwrap(), PAYLOAD_VERSION).unwrap();
        assert_eq!(back, c);
        assert_eq!(ClaimCause::from_code(cause.code()), Some(cause));
    }
    let failed = ConsoleClaim {
        state: ClaimState::Failed,
        rev: 3,
        sealed: None,
        issued: None,
        cause: Some(ClaimCause::Denied),
        ..authorized_claim()
    };
    let no_cause = ConsoleClaim {
        cause: None,
        ..failed.clone()
    };
    let cause_in_2 = ConsoleClaim {
        cause: Some(ClaimCause::Denied),
        ..authorized_claim()
    };
    let still_sealed = ConsoleClaim {
        sealed: authorized_claim().sealed,
        issued: authorized_claim().issued,
        ..failed
    };
    for bad in [no_cause, cause_in_2, still_sealed] {
        assert!(matches!(
            encode_console_claim(&bad),
            Err(CodecError::Rule(_))
        ));
    }
    assert_eq!(ClaimCause::from_code(0), None);
    assert_eq!(ClaimCause::from_code(9), None);
}

/// The 0x8020 codec: ALLOW a round trip; DENY a payload version 2 of the same bytes.
#[test]
fn a_consumed_claim_round_trips() {
    let c = ConsumedClaim {
        claim_id: EnrollmentClaimId::from_bytes(id16(0x1B)).unwrap(),
        kind: ConsoleClaimKind::ConsolePairing,
        request_key: [0x5a; 32],
        console_id: ConsoleId::from_bytes(id16(0xC0)).unwrap(),
        consumed_at: 42,
        prune_not_before: 1_762_487_300,
    };
    let bytes = encode_consumed_claim(&c).unwrap();
    assert_eq!(decode_consumed_claim(&bytes, PAYLOAD_VERSION).unwrap(), c);
    assert_eq!(
        decode_consumed_claim(&bytes, 2),
        Err(CodecError::UnknownPayloadVersion(2))
    );
}
