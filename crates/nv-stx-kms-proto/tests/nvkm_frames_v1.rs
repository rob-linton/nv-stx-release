//! CT-KEY-04 (golden frames, header refusals) and CT-KEY-25 (unknown codes refused) for the `nvkms/1` codec of
//! WP-D3-14 slice 1, against `schemas/rpc/kms/v1/fixtures/nvkm.v1/cases.tsv`, written by the independent encoder
//! `tools/fixture-ref/nvkm_ref.py` from SEAM-15 §3.12.3-§3.13 and the `.proto` files. Every `ok` frame decodes and
//! re-encodes byte for byte; every refusal is asserted by its label. The unit tests below cover what the table does
//! not: both halves of the encoder's field check, wiping and redaction, and the typed accessors.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_kms_proto::frame::{
    DEFAULT_MAX_BODY, FrameError, FrameHeader, FrameType, HARD_MAX_BODY, HEADER_LEN, decode_frame,
    encode_frame,
};
use nv_stx_kms_proto::keyref::KeyDomain;
use nv_stx_kms_proto::lease_types::KeySelector;
use nv_stx_kms_proto::messages::{
    AcquireLease, Body, Hello, Message, ProtocolVersion, SessionError, SessionScope, request,
};
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KeyStatus, ReleaseMode};
use nv_stx_types::id::{KeyId, NamespaceId, SecurityDomainId, TenantId};
use nv_stx_types::scope::NamespaceScope;

const CASES: &str = include_str!("../../../schemas/rpc/kms/v1/fixtures/nvkm.v1/cases.tsv");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cases() -> Vec<(String, Vec<u8>, String)> {
    CASES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let mut it = l.split('\t');
            let name = it.next().unwrap().to_owned();
            let frame = unhex(it.next().unwrap());
            let expect = it.next().unwrap().to_owned();
            assert!(it.next().is_none(), "{name}: extra column");
            (name, frame, expect)
        })
        .collect()
}

#[test]
fn ct_key_04_every_golden_frame_decodes_and_re_encodes_byte_for_byte() {
    let mut ok = 0;
    for (name, frame, expect) in cases() {
        if expect != "ok" {
            continue;
        }
        let (header, msg) = decode_frame(&frame, DEFAULT_MAX_BODY)
            .unwrap_or_else(|e| panic!("{name}: refused: {}", e.label()));
        assert_eq!(header.frame_type, msg.frame_type(), "{name}");
        assert_eq!(
            header.flags,
            msg.flags(),
            "{name}: flags follow the message"
        );
        let again = encode_frame(header.stream_id, &msg, DEFAULT_MAX_BODY)
            .unwrap_or_else(|e| panic!("{name}: re-encode refused: {}", e.label()));
        assert_eq!(again.wire(), &frame[..], "{name}: re-encode differs");
        ok += 1;
    }
    assert!(ok >= 13, "only {ok} golden frames");
}

#[test]
fn ct_key_04_ct_key_25_every_refusal_is_the_expected_one() {
    let mut seen = std::collections::BTreeSet::new();
    for (name, frame, expect) in cases() {
        let Some(want) = expect.strip_prefix("err ") else {
            continue;
        };
        let got = decode_frame(&frame, DEFAULT_MAX_BODY)
            .map(|_| ())
            .expect_err(&name);
        assert_eq!(got.label(), want, "{name}");
        seen.insert(got.label());
    }
    // The refusal table the work package names: each class is present at least once.
    for class in [
        "BadMagic",
        "BadVersion",
        "UndefinedFlags",
        "UnknownType",
        "Oversize",
        "ReservedSet",
        "Truncated",
        "NotCanonical",
        "Undecodable",
        "StreamId",
        "FlagPlacement",
        "SecretFlag",
        "LengthMismatch",
        "VersionUnsupported",
        "RequiredFeatureUnknown",
        "Method",
    ] {
        assert!(seen.contains(class), "no {class} case");
    }
}

#[test]
fn header_cap_is_the_negotiated_max_body_clamped_to_the_hard_cap() {
    let frame = valid_frame("hello-namespace");
    let mut head: [u8; HEADER_LEN] = frame[..HEADER_LEN].try_into().unwrap();
    let set_len = |h: &mut [u8; HEADER_LEN], n: u32| h[16..20].copy_from_slice(&n.to_be_bytes());
    set_len(&mut head, DEFAULT_MAX_BODY);
    assert!(FrameHeader::decode(&head, DEFAULT_MAX_BODY).is_ok());
    set_len(&mut head, DEFAULT_MAX_BODY + 1);
    assert_eq!(
        FrameHeader::decode(&head, DEFAULT_MAX_BODY),
        Err(FrameError::Oversize(DEFAULT_MAX_BODY + 1))
    );
    assert!(FrameHeader::decode(&head, HARD_MAX_BODY).is_ok());
    set_len(&mut head, HARD_MAX_BODY + 1);
    // A larger configured limit never lifts the hard cap.
    assert_eq!(
        FrameHeader::decode(&head, u32::MAX),
        Err(FrameError::Oversize(HARD_MAX_BODY + 1))
    );
}

fn valid_frame(name: &str) -> Vec<u8> {
    cases().into_iter().find(|(n, _, _)| n == name).unwrap().1
}

fn decoded(name: &str) -> Message {
    decode_frame(&valid_frame(name), DEFAULT_MAX_BODY)
        .unwrap()
        .1
}

#[test]
fn the_encoder_refuses_what_the_decoder_refuses() {
    let Message::Hello(h) = decoded("hello-namespace") else {
        panic!()
    };
    let bad = [
        (
            Hello {
                node_id: vec![0; 16],
                ..h.clone()
            },
            FrameError::Field("node_id"),
        ),
        (
            Hello {
                version: Some(ProtocolVersion { major: 2, minor: 0 }),
                ..h.clone()
            },
            FrameError::VersionUnsupported,
        ),
        (
            Hello {
                admission_result: vec![1; 4097],
                ..h.clone()
            },
            FrameError::Field("admission_result"),
        ),
        (
            Hello {
                required_features: 1 << 5,
                ..h.clone()
            },
            FrameError::RequiredFeatureUnknown,
        ),
    ];
    for (m, want) in bad {
        let msg = Message::Hello(m);
        assert_eq!(encode_frame(0, &msg, DEFAULT_MAX_BODY).unwrap_err(), want);
        // A receiver refuses the same body from a sender that skipped the check.
        let Message::Hello(inner) = &msg else {
            panic!()
        };
        let raw = prost::Message::encode_to_vec(inner);
        assert_eq!(Hello::decode_body(&raw).unwrap_err(), want);
    }
    // A session frame is refused on a request stream, and a request on stream 0, on the sending side too.
    assert_eq!(
        encode_frame(1, &Message::Hello(h), DEFAULT_MAX_BODY).unwrap_err(),
        FrameError::StreamId
    );
    let Message::Request(r) = decoded("request-acquire-object-record") else {
        panic!()
    };
    assert_eq!(
        encode_frame(0, &Message::Request(r), DEFAULT_MAX_BODY).unwrap_err(),
        FrameError::StreamId
    );
}

#[test]
fn lease_material_is_redacted_moved_out_and_flagged_secret() {
    let mut msg = decoded("response-grant-object-record");
    assert!(msg.carries_material());
    let shown = format!("{msg:?}");
    assert!(shown.contains("WorkingKey(32 bytes)"), "{shown}");
    assert!(!shown.contains("75, 75"), "key bytes printed: {shown}");
    let frame = encode_frame(1, &msg, DEFAULT_MAX_BODY).unwrap();
    assert_eq!(
        format!("{frame:?}"),
        format!("WireFrame({} bytes)", frame.len())
    );
    let Message::Response(r) = &mut msg else {
        panic!()
    };
    let grant = r.lease_grant_mut().unwrap();
    assert_eq!(
        grant.key_ref().unwrap().domain().purpose(),
        KeyPurpose::ObjectRecord
    );
    let key = grant.take_working_key().unwrap();
    assert_eq!(key.as_slice(), &[0x4B; 32]);
    // The grant no longer holds the bytes, so a re-encode refuses the now-empty key.
    assert_eq!(grant.take_working_key().unwrap().len(), 0);
    assert_eq!(
        encode_frame(1, &msg, DEFAULT_MAX_BODY).unwrap_err(),
        FrameError::Field("material")
    );
}

/// Slice 2a, SEAM-15 INV-KEY-12, INV-KEY-27: a DEK batch and an unwrap answer travel as `SECRET_BODY`, print no DEK
/// byte, and give their DEKs up once (moved out of the grant); an unwrap answer with only refusals carries no
/// material. The typed request accessors return the golden values.
#[test]
fn dek_batches_and_unwrapped_deks_are_redacted_moved_out_and_flagged_secret() {
    let mut msg = decoded("response-dek-batch-grant");
    assert!(msg.carries_material());
    let shown = format!("{msg:?}");
    assert!(shown.contains("DekBatch(2 items)"), "{shown}");
    assert!(
        !shown.contains("77, 77") && !shown.contains("78, 78"),
        "DEK bytes printed: {shown}"
    );
    let Message::Response(r) = &mut msg else {
        panic!()
    };
    let items = r.dek_batch_grant_mut().unwrap().take_dek_batch().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].dek.as_ref(), &[0x4D; 32]);
    assert_eq!(items[1].dek.as_ref(), &[0x4E; 32]);
    assert!(!format!("{:?}", items[0]).contains("77, 77"));
    assert!(
        r.dek_batch_grant_mut()
            .unwrap()
            .take_dek_batch()
            .unwrap()
            .is_empty()
    );
    // the emptied batch is refused on re-encode
    assert_eq!(
        encode_frame(1, &msg, DEFAULT_MAX_BODY).unwrap_err(),
        FrameError::Field("material.items")
    );

    let msg = decoded("response-unwrapped-deks");
    assert!(msg.carries_material());
    let shown = format!("{msg:?}");
    assert!(
        shown.contains("Dek(<32 bytes>)") && shown.contains("Status(15)"),
        "{shown}"
    );
    assert!(!shown.contains("77, 77"), "DEK bytes printed: {shown}");
    assert!(!decoded("response-unwrapped-deks-all-refused").carries_material());

    let Message::Request(req) = decoded("request-issue-dek-batch") else {
        panic!()
    };
    let Some(request::Body::IssueDekBatch(b)) = &req.body else {
        panic!()
    };
    assert_eq!(b.domain().unwrap().purpose(), KeyPurpose::ObjectRecord);
    assert_eq!((b.suite().unwrap(), b.count().unwrap()), (0x0202, 2));
    let Message::Request(req) = decoded("request-unwrap-deks") else {
        panic!()
    };
    let Some(request::Body::UnwrapDeks(u)) = &req.body else {
        panic!()
    };
    assert_eq!(u.items.len(), 2);
    let (_, kc, wd, _) = u.items[1].parts().unwrap();
    assert_eq!((kc.len(), wd), (40, &[0u8][..]));
}

/// S4.3 `RewrapEnvelopes`: the request carries the typed domain, target version and item envelopes; the answer
/// carries wrapped DEKs and statuses only, so it is never flagged secret (its frame without `SECRET_BODY` is the
/// golden one, and the same body with the flag is refused in the table).
#[test]
fn rewrap_envelopes_carry_typed_values_and_no_key_material() {
    let Message::Request(req) = decoded("request-rewrap-envelopes") else {
        panic!()
    };
    let Some(request::Body::RewrapEnvelopes(r)) = &req.body else {
        panic!()
    };
    assert_eq!(r.domain().unwrap().purpose(), KeyPurpose::ObjectRecord);
    assert_eq!(r.to_version().unwrap().get(), 2);
    assert_eq!(r.items.len(), 2);
    let (kc, wd) = r.items[1].parts().unwrap();
    assert_eq!((kc.len(), wd), (40, &[0u8][..]));

    let msg = decoded("response-rewrapped-envelopes");
    assert!(!msg.carries_material());
    let Message::Response(resp) = &msg else {
        panic!()
    };
    let items = &resp.rewrapped_envelopes().unwrap().items;
    assert_eq!(items.len(), 2);
    assert!(matches!(
        &items[0].outcome,
        Some(nv_stx_kms_proto::messages::rewrapped_envelope::Outcome::WrappedDekValue(w)) if w.len() == 80
    ));
    assert_eq!(
        items[1].outcome,
        Some(nv_stx_kms_proto::messages::rewrapped_envelope::Outcome::Status(6))
    );
}

#[test]
fn acquire_lease_carries_the_existing_typed_values() {
    let scope = NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
    };
    let domain = KeyDomain::new(
        scope,
        Some(SecurityDomainId::from_bytes([3; 16]).unwrap()),
        KeyPurpose::ObjectRecord,
    )
    .unwrap();
    let selector = KeySelector::Exact {
        key_id: KeyId::from_bytes([4; 16]).unwrap(),
        version: nv_stx_kms_proto::keyref::KeyVersion::new(9).unwrap(),
    };
    let a = AcquireLease::new(
        &domain,
        &selector,
        KeyOps::UNWRAP,
        ReleaseMode::LeasedWorkingKey,
        600_000,
        "get",
    );
    assert_eq!(a.domain().unwrap(), domain);
    assert_eq!(a.selector().unwrap(), selector);
    let Message::Request(mut r) = decoded("request-acquire-object-record") else {
        panic!()
    };
    r.scope = Some(SessionScope::namespace(&scope));
    r.body = Some(request::Body::AcquireLease(a));
    let frame = encode_frame(9, &Message::Request(r), DEFAULT_MAX_BODY).unwrap();
    let (h, back) = decode_frame(frame.wire(), DEFAULT_MAX_BODY).unwrap();
    assert_eq!((h.frame_type, h.stream_id), (FrameType::Request, 9));
    let Message::Request(back) = back else {
        panic!()
    };
    assert_eq!(back.scope.unwrap().namespace_scope().unwrap(), Some(scope));
}

#[test]
fn a_refusal_maps_to_its_session_error() {
    assert_eq!(FrameError::BadMagic.key_status(), None);
    assert!(SessionError::for_refusal(&FrameError::BadMagic).is_none());
    assert_eq!(
        FrameError::BadVersion(2).key_status(),
        Some(KeyStatus::VersionUnsupported)
    );
    assert_eq!(
        FrameError::RequiredFeatureUnknown.key_status(),
        Some(KeyStatus::VersionUnsupported)
    );
    let e = SessionError::for_refusal(&FrameError::NotCanonical).unwrap();
    assert_eq!(e.status, u32::from(KeyStatus::ProtocolViolation.code()));
    let frame = encode_frame(0, &Message::SessionError(e), DEFAULT_MAX_BODY).unwrap();
    assert!(decode_frame(frame.wire(), DEFAULT_MAX_BODY).is_ok());
}
