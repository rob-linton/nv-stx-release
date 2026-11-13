//! The svcadmit codec: golden bytes for each frame kind (the vectors are hand-encoded protobuf, written out by an
//! independent encoder outside this crate, never produced by `encode_frame`), the strict decoder, the header checks
//! and bounds, the nonce reply's grant, and the refusal code names against the SEAM-20 registry.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;

const TD: &str = "dev-0123456789abcdef";
const NODE_TEXT: &str = "nd_01234567890abcdefghjkmnpqr";

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn node() -> NodeId {
    NodeId::parse_text(NODE_TEXT).unwrap()
}

fn nonce() -> [u8; NONCE_LEN] {
    core::array::from_fn(|i| 0x20 + u8::try_from(i).unwrap())
}

const GOLD_NONCE_REQUEST: &str = "4e56534101010000";
const GOLD_NONCE: &str = "4e565341010200570a20202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f121464\
                          65762d303132333435363738396162636465661a1d6e645f30313233343536373839306162636465666768\
                          6a6b6d6e707172";
const GOLD_ISSUE: &str = "4e5653410103004f0a41042222222222222222222222222222222222222222222222222222222222222222222222\
                          222222222222222222222222222222222222222222222222222222222212083006020101020102\
                          1804";
const GOLD_ISSUED: &str = "4e5653410104000c0a046c6561660a04726f6f74";
const GOLD_REFUSAL: &str = "4e565341017f00120a1049445f524f4c455f4d49534d41544348";

fn gold(s: &str) -> Vec<u8> {
    unhex(&s.split_whitespace().collect::<String>())
}

fn issue_request() -> IssueRequest {
    let mut pk = vec![0x04];
    pk.extend_from_slice(&[0x22; 64]);
    IssueRequest {
        public_key: pk,
        pop: vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02],
        role: 4,
    }
}

/// Golden bytes, each frame kind: the encoder writes exactly the vector, and reading the vector back (header, then the
/// strict decoder) gives the same message.
#[test]
fn golden_bytes_for_each_frame_kind() {
    assert_eq!(
        encode_frame(Kind::NonceRequest, &NonceRequest {}).unwrap(),
        gold(GOLD_NONCE_REQUEST)
    );
    let reply = NonceReply::new(&nonce(), TD, &node());
    assert_eq!(reply.node, NODE_TEXT, "canonical NodeId text");
    assert_eq!(encode_frame(Kind::Nonce, &reply).unwrap(), gold(GOLD_NONCE));
    assert_eq!(
        encode_frame(Kind::IssueRequest, &issue_request()).unwrap(),
        gold(GOLD_ISSUE)
    );
    let issued = IssueReply {
        chain: vec![b"leaf".to_vec(), b"root".to_vec()],
    };
    assert_eq!(
        encode_frame(Kind::Issued, &issued).unwrap(),
        gold(GOLD_ISSUED)
    );
    assert_eq!(
        RefusalCode::RoleMismatch.frame().unwrap(),
        gold(GOLD_REFUSAL)
    );

    let all = [
        Kind::NonceRequest,
        Kind::Nonce,
        Kind::IssueRequest,
        Kind::Issued,
        Kind::Refusal,
    ];
    let read = |g: &str| {
        let bytes = gold(g);
        read_frame(&mut bytes.as_slice(), &all, MAX_REPLY_BODY).unwrap()
    };
    let (k, b) = read(GOLD_NONCE_REQUEST);
    assert_eq!(k, Kind::NonceRequest);
    assert_eq!(decode_canonical::<NonceRequest>(&b), Some(NonceRequest {}));
    let (k, b) = read(GOLD_NONCE);
    assert_eq!(k, Kind::Nonce);
    let r: NonceReply = decode_canonical(&b).unwrap();
    assert_eq!(r, reply);
    assert_eq!(
        r.grant(),
        Some(NonceGrant {
            nonce: nonce(),
            trust_domain: TD.to_owned(),
            node: node()
        })
    );
    let (k, b) = read(GOLD_ISSUE);
    assert_eq!(k, Kind::IssueRequest);
    let r: IssueRequest = decode_canonical(&b).unwrap();
    assert_eq!(r, issue_request());
    assert!(r.shape_ok());
    let (k, b) = read(GOLD_ISSUED);
    assert_eq!(k, Kind::Issued);
    assert_eq!(decode_canonical::<IssueReply>(&b), Some(issued));
    let (k, b) = read(GOLD_REFUSAL);
    assert_eq!(k, Kind::Refusal);
    let code = decode_canonical::<RefusalBody>(&b).unwrap().code;
    assert_eq!(
        RefusalCode::from_name(&code),
        Some(RefusalCode::RoleMismatch)
    );
}

/// DENY: the header is refused for another magic, another version, an unknown kind, a kind the side does not accept
/// and a length over the bound (from the header alone: the body is never read); a stream that ends early is `Closed`.
/// PRESERVE: the same header with the right fields, and a length exactly at the bound.
#[test]
fn header_checks_and_bounds() {
    let ok = [b'N', b'V', b'S', b'A', 1, 0x01, 0, 0];
    assert_eq!(
        parse_header(ok, &[Kind::NonceRequest], MAX_REQUEST_BODY),
        Ok((Kind::NonceRequest, 0))
    );
    let at = MAX_REQUEST_BODY.to_be_bytes();
    assert_eq!(
        parse_header(
            [b'N', b'V', b'S', b'A', 1, 0x03, at[0], at[1]],
            &[Kind::IssueRequest],
            MAX_REQUEST_BODY
        ),
        Ok((Kind::IssueRequest, MAX_REQUEST_BODY))
    );
    let over = (MAX_REQUEST_BODY + 1).to_be_bytes();
    for (what, h) in [
        ("magic", [b'N', b'V', b'S', b'B', 1, 0x01, 0, 0]),
        ("version 0", [b'N', b'V', b'S', b'A', 0, 0x01, 0, 0]),
        ("version 2", [b'N', b'V', b'S', b'A', 2, 0x01, 0, 0]),
        ("unknown kind", [b'N', b'V', b'S', b'A', 1, 0x55, 0, 0]),
        ("unaccepted kind", [b'N', b'V', b'S', b'A', 1, 0x03, 0, 0]),
        (
            "over the bound",
            [b'N', b'V', b'S', b'A', 1, 0x01, over[0], over[1]],
        ),
    ] {
        assert_eq!(
            parse_header(h, &[Kind::NonceRequest], MAX_REQUEST_BODY),
            Err(ReadError::Malformed),
            "{what}"
        );
        // read_frame refuses on the header: no body follows and none is waited for
        assert_eq!(
            read_frame(&mut h.as_slice(), &[Kind::NonceRequest], MAX_REQUEST_BODY),
            Err(ReadError::Malformed),
            "{what}"
        );
    }
    assert_eq!(
        read_frame(&mut &ok[..5], &[Kind::NonceRequest], MAX_REQUEST_BODY),
        Err(ReadError::Closed)
    );
    let short_body = [b'N', b'V', b'S', b'A', 1, 0x01, 0, 3, 0x0a];
    assert_eq!(
        read_frame(
            &mut short_body.as_slice(),
            &[Kind::NonceRequest],
            MAX_REQUEST_BODY
        ),
        Err(ReadError::Closed)
    );
    assert_eq!(MAX_REPLY_BODY, 16 * 1024);
}

/// DENY: the strict decoder refuses an unknown field, a repeated field, a non-minimal varint and a default value
/// written out; and the version-1 decoder without fields 2 and 3 (the shape before this change) refuses the new nonce
/// reply rather than read it silently. PRESERVE: the canonical encodings decode.
#[test]
fn the_decoder_is_strict() {
    // NonceRequest with field 1
    assert_eq!(decode_canonical::<NonceRequest>(&[0x0a, 0x01, 0x00]), None);
    assert_eq!(decode_canonical::<NonceRequest>(&[]), Some(NonceRequest {}));
    // RefusalBody with field 1 twice
    assert_eq!(
        decode_canonical::<RefusalBody>(&[0x0a, 0x01, b'A', 0x0a, 0x01, b'B']),
        None
    );
    // IssueRequest role 4 as a two-byte varint, and role 0 written out
    assert_eq!(decode_canonical::<IssueRequest>(&[0x18, 0x84, 0x00]), None);
    assert_eq!(decode_canonical::<IssueRequest>(&[0x18, 0x00]), None);
    assert_eq!(
        decode_canonical::<IssueRequest>(&[0x18, 0x04]),
        Some(IssueRequest {
            public_key: vec![],
            pop: vec![],
            role: 4
        })
    );

    #[derive(Clone, PartialEq, Eq, ::prost::Message)]
    struct NonceReplyBefore {
        #[prost(bytes = "vec", tag = "1")]
        nonce: Vec<u8>,
    }
    let body = &gold(GOLD_NONCE)[HEADER_LEN..];
    assert_eq!(decode_canonical::<NonceReplyBefore>(body), None);
    assert!(decode_canonical::<NonceReply>(body).is_some());
}

/// DENY: a nonce reply grants nothing with a nonce of another length, no or a `prod` or a malformed trust domain, or
/// no, a non-canonical or an all-zero node (the reply of the version without fields 2 and 3 included). PRESERVE: the
/// golden reply grants.
#[test]
fn a_nonce_reply_grants_only_when_every_field_is_well_formed() {
    let good = NonceReply::new(&nonce(), TD, &node());
    assert!(good.grant().is_some());
    let mut cases: Vec<(&str, NonceReply)> = Vec::new();
    let mut r = good.clone();
    r.nonce.pop();
    cases.push(("short nonce", r));
    let mut r = good.clone();
    r.nonce.push(0);
    cases.push(("long nonce", r));
    for (what, td) in [
        ("no domain", ""),
        ("prod", "prod"),
        ("uppercase", "dev-0123456789ABCDEF"),
        ("bare dev", "dev-"),
        ("too long", "dev-0123456789abcdef0"),
    ] {
        let mut r = good.clone();
        r.trust_domain = td.to_owned();
        cases.push((what, r));
    }
    for (what, n) in [
        ("no node", ""),
        ("uppercase node", "nd_01234567890ABCDEFGHJKMNPQR"),
        ("another kind", "cl_01234567890abcdefghjkmnpqr"),
        ("all zero", "nd_00000000000000000000000000"),
    ] {
        let mut r = good.clone();
        r.node = n.to_owned();
        cases.push((what, r));
    }
    cases.push((
        "before fields 2 and 3",
        NonceReply {
            nonce: nonce().to_vec(),
            trust_domain: String::new(),
            node: String::new(),
        },
    ));
    for (what, r) in cases {
        assert_eq!(r.grant(), None, "{what}");
    }
}

/// DENY: a key of 64 or 66 bytes, a proof of 7 or 73 bytes is out of shape. PRESERVE: 65 bytes and 8..=72 bytes.
#[test]
fn issue_request_bounds() {
    let mut r = issue_request();
    assert!(r.shape_ok());
    for len in [MIN_POP_LEN, MAX_POP_LEN] {
        r.pop = vec![1; len];
        assert!(r.shape_ok(), "{len}");
    }
    for len in [MIN_POP_LEN - 1, MAX_POP_LEN + 1] {
        r.pop = vec![1; len];
        assert!(!r.shape_ok(), "{len}");
    }
    r.pop = vec![1; 70];
    for len in [P256_POINT_LEN - 1, P256_POINT_LEN + 1] {
        r.public_key = vec![4; len];
        assert!(!r.shape_ok(), "{len}");
    }
}

/// Every refusal code is a registered, Active SEAM-20 code, its name round-trips, and a name outside the list is not a
/// refusal code.
#[test]
fn refusal_codes_are_registered() {
    for c in RefusalCode::ALL {
        let e = nv_stx_errors::registry::lookup_name(c.as_str())
            .unwrap_or_else(|| panic!("{} is not registered", c.as_str()));
        assert_eq!(
            e.status(),
            nv_stx_errors::registry::CodeStatus::Active,
            "{}",
            c.as_str()
        );
        assert_eq!(RefusalCode::from_name(c.as_str()), Some(c));
    }
    assert_eq!(RefusalCode::from_name("ID_TRUST_DOMAIN_MISMATCH"), None);
    assert_eq!(RefusalCode::from_name(""), None);
}

// WP-D3-17 L2: the service-admission frames (hand-encoded vectors, never produced by `encode_frame`).
const GOLD_PARAMS_REQUEST: &str = "4e56534101050000";
const GOLD_PARAMS: &str = "4e565341010600470a146465762d30313233343536373839616263646566121d6e645f3031323334353637\
                           38393061626364656667686a6b6d6e7071721a1044444444444444444444444444444444";
const GOLD_DECISION: &str = "4e565341010800050a03646563";

fn gold_pop() -> Vec<u8> {
    // header (kind 0x07, 81 bytes), key 1 (65 bytes: 0x04 then 64 x 0x22), key 2 (8 bytes), key 3 = 4, key 4 = 1
    gold(&format!(
        "4e565341010700510a4104{}12083006020101020102 1804 2001",
        "22".repeat(64)
    ))
}

fn service_pop() -> ServicePop {
    let i = issue_request();
    ServicePop {
        public_key: i.public_key,
        pop: i.pop,
        role: 4,
        config_generation: 1,
    }
}

/// L2 golden bytes: the parameters request and reply, the proof and the decision reply encode to exactly the vectors
/// and decode back strictly.
#[test]
fn l2_golden_bytes_for_the_service_admission_frames() {
    let params = AdmissionParams::new(TD, &node(), &[0x44; 16]);
    let cases: [(Vec<u8>, Vec<u8>, Kind); 3] = [
        (
            encode_frame(Kind::AdmissionParamsRequest, &AdmissionParamsRequest {}).unwrap(),
            gold(GOLD_PARAMS_REQUEST),
            Kind::AdmissionParamsRequest,
        ),
        (
            encode_frame(Kind::AdmissionParams, &params).unwrap(),
            gold(GOLD_PARAMS),
            Kind::AdmissionParams,
        ),
        (
            encode_frame(Kind::ServicePop, &service_pop()).unwrap(),
            gold_pop(),
            Kind::ServicePop,
        ),
    ];
    for (encoded, vector, kind) in cases {
        assert_eq!(encoded, vector, "{kind:?}");
        let (k, body) = read_frame(&mut vector.as_slice(), &[kind], MAX_REPLY_BODY).unwrap();
        assert_eq!(k, kind);
        assert_eq!(body.as_slice(), &vector[HEADER_LEN..]);
    }
    let decision = ServiceDecisionReply {
        decision: b"dec".to_vec(),
    };
    assert_eq!(
        encode_frame(Kind::ServiceDecision, &decision).unwrap(),
        gold(GOLD_DECISION)
    );
    let (_, body) = read_frame(
        &mut gold(GOLD_PARAMS).as_slice(),
        &[Kind::AdmissionParams],
        MAX_REPLY_BODY,
    )
    .unwrap();
    let back: AdmissionParams = decode_canonical(&body).unwrap();
    assert_eq!(
        back.grant().unwrap(),
        ParamsGrant {
            trust_domain: TD.into(),
            node: node(),
            device_admission: [0x44; 16]
        }
    );
    let (_, body) = read_frame(
        &mut gold_pop().as_slice(),
        &[Kind::ServicePop],
        MAX_REQUEST_BODY,
    )
    .unwrap();
    assert_eq!(
        decode_canonical::<ServicePop>(&body).unwrap(),
        service_pop()
    );
}

/// L2: parameters grant only when well formed (a `prod` domain included: the codec is not development-only), and a
/// proof's shape needs a 65-byte key, an 8..=72-byte proof and a non-zero configuration generation.
#[test]
fn l2_params_grant_and_pop_shape() {
    assert!(
        AdmissionParams::new("prod", &node(), &[1; 16])
            .grant()
            .is_some()
    );
    let mut p = AdmissionParams::new(TD, &node(), &[1; 16]);
    p.trust_domain = "Dev-x".into();
    assert!(p.grant().is_none(), "bad trust domain");
    let mut p = AdmissionParams::new(TD, &node(), &[1; 16]);
    p.node = "nd_x".into();
    assert!(p.grant().is_none(), "bad node");
    let mut p = AdmissionParams::new(TD, &node(), &[1; 16]);
    p.device_admission.pop();
    assert!(p.grant().is_none(), "15-byte lineage");
    assert!(service_pop().shape_ok());
    let mut s = service_pop();
    s.config_generation = 0;
    assert!(!s.shape_ok(), "generation 0");
    let mut s = service_pop();
    s.public_key.pop();
    assert!(!s.shape_ok(), "64-byte key");
    let mut s = service_pop();
    s.pop = vec![0; MAX_POP_LEN + 1];
    assert!(!s.shape_ok(), "73-byte proof");
}

/// L2, the XO's skew ruling: a served decision may be at most TTL_MAX + 5 s ahead of local time (at the bound: held;
/// one millisecond past it: refused); the poll interval is min(lifetime / 6, 60 s), jittered into its upper half
/// (the lead's L2a ruling), with a 100 ms floor.
#[test]
fn l2_the_served_not_after_cap_and_the_poll_interval() {
    let now = 1_900_000_000_000;
    let bound = now + SERVICE_TTL_MAX_MS + SERVICE_TTL_SKEW_SLACK_MS;
    assert!(served_not_after_ok(bound, now));
    assert!(!served_not_after_ok(bound + 1, now));
    assert!(
        served_not_after_ok(now, now),
        "an expired one is not this check's refusal"
    );
    assert!(!served_not_after_ok(u64::MAX, now));
    // (lifetime, base): 72 h is capped at 60 s; 1.2 s is a sixth; nothing and a backwards lifetime are the floor
    for (life, base) in [(SERVICE_TTL_MAX_MS, POLL_MAX_MS), (1_200, 200), (0, 100)] {
        for _ in 0..64 {
            let p = poll_interval_ms(now, now + life);
            assert!(p >= base / 2 && p <= base, "{life}: {p}");
        }
    }
    let p = poll_interval_ms(now + 5, now);
    assert!(
        (50..=100).contains(&p),
        "a lifetime that runs backwards: {p}"
    );
}

/// The agent side of one fetch over `s`, answering `reply` to the proof after checking it verifies over the message
/// its parameters imply.
fn agent_side(
    s: &mut std::os::unix::net::UnixStream,
    lineage: [u8; 16],
    reply: Result<Vec<u8>, RefusalCode>,
) {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
    let (k, _) = read_frame(s, &[Kind::AdmissionParamsRequest], MAX_REQUEST_BODY).unwrap();
    assert_eq!(k, Kind::AdmissionParamsRequest);
    let f = encode_frame(
        Kind::AdmissionParams,
        &AdmissionParams::new(TD, &node(), &lineage),
    )
    .unwrap();
    write_frame(s, &f).unwrap();
    let (_, body) = read_frame(s, &[Kind::ServicePop], MAX_REQUEST_BODY).unwrap();
    let p: ServicePop = decode_canonical(&body).unwrap();
    let role = ServiceRole::from_code(u16::try_from(p.role).unwrap()).unwrap();
    let msg = svc_pop_message(TD, &node(), role, &lineage, p.config_generation);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &p.public_key)
        .verify(&msg, &p.pop)
        .expect("the proof verifies over the parameters' message");
    let f = match reply {
        Ok(d) => {
            encode_frame(Kind::ServiceDecision, &ServiceDecisionReply { decision: d }).unwrap()
        }
        Err(c) => c.frame().unwrap(),
    };
    write_frame(s, &f).unwrap();
}

/// L2, the role side end to end over a socket pair. ALLOW: the decision bytes come back, and a second fetch with the
/// same parameters reuses the cached proof (the key signs once); new parameters sign again. DENY: the agent's
/// `ID_ADMISSION_MISSING` and `ID_ADMISSION_REVOKED` are the refusal, never bytes; an empty decision is malformed.
#[test]
fn l2_fetch_service_decision_round_trip() {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap();
    let point = key.public_key().as_ref().to_vec();
    let mut signed = 0;
    let mut cache = None;
    let run = |lineage: [u8; 16],
               reply: Result<Vec<u8>, RefusalCode>,
               cache: &mut Option<PopCache>,
               signed: &mut u32| {
        let (mut a, mut b) = std::os::unix::net::UnixStream::pair().unwrap();
        let t = std::thread::spawn(move || agent_side(&mut b, lineage, reply));
        let r = fetch_service_decision(&mut a, ServiceRole::Storage, &point, 1, cache, &mut |m| {
            *signed += 1;
            Some(key.sign(&rng, m).ok()?.as_ref().to_vec())
        });
        t.join().unwrap();
        r
    };
    assert_eq!(
        run([7; 16], Ok(b"decision".to_vec()), &mut cache, &mut signed),
        Ok(b"decision".to_vec())
    );
    assert_eq!(
        run([7; 16], Ok(b"again".to_vec()), &mut cache, &mut signed),
        Ok(b"again".to_vec())
    );
    assert_eq!(signed, 1, "the same parameters reuse the proof");
    assert_eq!(
        run([8; 16], Ok(b"new".to_vec()), &mut cache, &mut signed),
        Ok(b"new".to_vec())
    );
    assert_eq!(signed, 2, "a new lineage signs again");
    for c in [RefusalCode::AdmissionMissing, RefusalCode::AdmissionRevoked] {
        assert_eq!(
            run([8; 16], Err(c), &mut cache, &mut signed),
            Err(FetchError::Refused(c))
        );
    }
    assert_eq!(
        run([8; 16], Ok(Vec::new()), &mut cache, &mut signed),
        Err(FetchError::Malformed)
    );
}
