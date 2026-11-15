//! The `internal.auz.evaluate` bodies: round trips, the cap, the decoder's refusals, the concealed encoding and the echo
//! check.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

const RACKS: &str = "mgmt:namespaces.observability.racks.read";

fn request() -> EvaluateRequest {
    EvaluateRequest {
        request_id: [0x11; 16],
        principal: PrincipalId::from_bytes([0xA1; 16]).unwrap(),
        principal_state_generation: PrincipalStateGeneration::new(3).unwrap(),
        action: RACKS.parse().unwrap(),
        tenant: TenantId::from_bytes([0x71; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x72; 16]).unwrap(),
    }
}

#[test]
fn a_request_round_trips_and_a_body_over_the_cap_is_refused() {
    let r = request();
    let body = encode_request(&r);
    assert_eq!(decode_request(&body).unwrap(), r);
    // the cap: a body one byte over MAX_BODY is refused before any decode, even padded with a valid prefix
    let mut big = body.clone();
    big.resize(MAX_BODY + 1, 0);
    assert_eq!(decode_request(&big), Err(Malformed));
}

#[test]
fn the_request_decoder_refuses_what_it_cannot_read_whole() {
    let base = || AuthzEvaluateRequest::decode(encode_request(&request()).as_slice()).unwrap();
    let bad: Vec<AuthzEvaluateRequest> = vec![
        AuthzEvaluateRequest::default(),
        AuthzEvaluateRequest {
            principal: None,
            ..base()
        },
        AuthzEvaluateRequest {
            target: None,
            ..base()
        },
        AuthzEvaluateRequest {
            request_id: vec![0; 16],
            ..base()
        },
        AuthzEvaluateRequest {
            request_id: vec![1; 15],
            ..base()
        },
        AuthzEvaluateRequest {
            action: "not an action".into(),
            ..base()
        },
        {
            let mut r = base();
            r.principal.as_mut().unwrap().principal_state_generation = 0;
            r
        },
        {
            let mut r = base();
            r.target.as_mut().unwrap().namespace_id = vec![0; 16];
            r
        },
    ];
    for b in bad {
        assert_eq!(decode_request(&b.encode_to_vec()), Err(Malformed), "{b:?}");
    }
    assert_eq!(decode_request(b"\xff\xff"), Err(Malformed));
}

#[test]
fn every_outcome_round_trips_through_the_echo_check() {
    let r = request();
    for a in [
        Answer::Allow {
            policy_generation: 7,
        },
        Answer::Concealed,
        Answer::Stale,
        Answer::Unavailable(Unavailable::Quorum),
        Answer::Unavailable(Unavailable::Dependency),
    ] {
        let d = decode_result(&encode_result(&r, a)).unwrap();
        assert_eq!(d.checked(&r), Ok(a));
    }
}

#[test]
fn the_concealed_encoding_is_written_out_and_carries_no_generation() {
    // outcome 2, then the echo: request_id, principal_id, action, tenant_id, namespace_id; no policy_generation, no
    // code, so a namespace that exists answers like one that does not
    let mut want = vec![0x08, 0x02, 0x12];
    let mut echo = vec![0x0A, 16];
    echo.extend([0x11; 16]);
    echo.extend([0x12, 16]);
    echo.extend([0xA1; 16]);
    echo.extend([0x1A, u8::try_from(RACKS.len()).unwrap()]);
    echo.extend(RACKS.as_bytes());
    echo.extend([0x22, 16]);
    echo.extend([0x71; 16]);
    echo.extend([0x2A, 16]);
    echo.extend([0x72; 16]);
    want.push(u8::try_from(echo.len()).unwrap());
    want.extend(echo);
    assert_eq!(encode_result(&request(), Answer::Concealed), want);
}

#[test]
fn an_echo_that_differs_in_any_field_is_refused_and_never_allows() {
    let r = request();
    let allow = Answer::Allow {
        policy_generation: 7,
    };
    let other = |f: &dyn Fn(&mut EvaluateRequest)| {
        let mut o = request();
        f(&mut o);
        decode_result(&encode_result(&o, allow))
            .unwrap()
            .checked(&r)
    };
    assert_eq!(other(&|o| o.request_id = [0x12; 16]), Err(EchoMismatch));
    assert_eq!(
        other(&|o| o.principal = PrincipalId::from_bytes([0xA2; 16]).unwrap()),
        Err(EchoMismatch)
    );
    assert_eq!(
        other(&|o| o.action = "mgmt:namespaces.security_profile.update".parse().unwrap()),
        Err(EchoMismatch)
    );
    assert_eq!(
        other(&|o| o.tenant = TenantId::from_bytes([0x73; 16]).unwrap()),
        Err(EchoMismatch)
    );
    assert_eq!(
        other(&|o| o.namespace = NamespaceId::from_bytes([0x74; 16]).unwrap()),
        Err(EchoMismatch)
    );
    // PRESERVE: the same request is answered
    assert_eq!(other(&|_| {}), Ok(allow));
}

#[test]
fn the_result_decoder_refuses_reserved_unset_and_inconsistent_answers() {
    let r = request();
    let base =
        || AuthzEvaluateResult::decode(encode_result(&r, Answer::Concealed).as_slice()).unwrap();
    let bad = vec![
        AuthzEvaluateResult::default(),
        AuthzEvaluateResult {
            outcome: AuthzEvaluateOutcome::Unspecified as i32,
            ..base()
        },
        // the reserved DENIED is never accepted while nothing sends it
        AuthzEvaluateResult {
            outcome: AuthzEvaluateOutcome::Denied as i32,
            ..base()
        },
        AuthzEvaluateResult {
            outcome: 9,
            ..base()
        },
        AuthzEvaluateResult {
            echo: None,
            ..base()
        },
        // ALLOW without a generation
        AuthzEvaluateResult {
            outcome: AuthzEvaluateOutcome::Allow as i32,
            ..base()
        },
        // a generation on CONCEALED
        {
            let mut b = base();
            b.echo.as_mut().unwrap().policy_generation = 4;
            b
        },
        // UNAVAILABLE without a code, or with an unknown one; a code on another outcome
        AuthzEvaluateResult {
            outcome: AuthzEvaluateOutcome::Unavailable as i32,
            ..base()
        },
        AuthzEvaluateResult {
            outcome: AuthzEvaluateOutcome::Unavailable as i32,
            unavailable_code: "ERR_INTERNAL".into(),
            ..base()
        },
        AuthzEvaluateResult {
            unavailable_code: "MD_QUORUM_UNAVAILABLE".into(),
            ..base()
        },
    ];
    for b in bad {
        assert_eq!(decode_result(&b.encode_to_vec()), Err(Malformed), "{b:?}");
    }
}

#[test]
fn the_unavailable_codes_are_the_registered_ones() {
    assert_eq!(
        nv_stx_errors::md::MD_QUORUM_UNAVAILABLE.name(),
        Some(Unavailable::Quorum.code_name())
    );
    assert_eq!(
        nv_stx_errors::auz::AUZ_DEPENDENCY_UNAVAILABLE.name(),
        Some(Unavailable::Dependency.code_name())
    );
}
