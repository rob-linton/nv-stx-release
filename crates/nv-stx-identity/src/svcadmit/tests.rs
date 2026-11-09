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
