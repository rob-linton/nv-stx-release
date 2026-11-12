//! CT-EXT-89 (SEAM-16 0.17 §3.19.5): the `nvpv/1` codec against the golden fixtures in
//! `schemas/rpc/fixtures/ext-provider/`, produced by the independent `tools/fixture-ref/nvpv_ref.py`. prost must encode
//! the same messages to the same bytes and decode them back, and the header codec must accept or refuse each fixture
//! header as its name says.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_extension_api::provider_channel::frame::{self, FrameError, FrameType};
use nv_stx_extension_api::provider_channel::proto::{
    ConfigApply, Dispatch, DispatchResult, FamilyOffer, Hello, HelloAck,
};
use prost::Message;

fn hex(s: &str) -> Vec<u8> {
    let s = s.trim();
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

macro_rules! fixture {
    ($p:literal) => {
        hex(include_str!(concat!(
            "../../../schemas/rpc/fixtures/ext-provider/",
            $p
        )))
    };
}

#[test]
fn ct_ext_89_messages_encode_to_the_reference_bytes() {
    let hello = Hello {
        release_digest: vec![7; 32],
        families: vec![
            FamilyOffer {
                id: "nv-stx.other.v1".into(),
                major: 1,
                minor: 0,
            },
            FamilyOffer {
                id: "nv-stx.test.echo.v1".into(),
                major: 1,
                minor: 2,
            },
        ],
        service_identity_ref: "svc:test-echo".into(),
        abi_min: 1,
        abi_max: 1,
        features_required: 0,
        features_optional: 0,
        extensions: Default::default(),
    };
    assert_eq!(hello.encode_to_vec(), fixture!("messages.v1/hello.hex"));
    assert_eq!(
        Hello::decode(fixture!("messages.v1/hello.hex").as_slice()).unwrap(),
        hello
    );
    let ack = HelloAck {
        accepted_families: vec![1],
        max_body: 262_144,
        credit_window: 4,
        abi: 1,
        extensions: Default::default(),
    };
    assert_eq!(ack.encode_to_vec(), fixture!("messages.v1/hello-ack.hex"));
    let d = Dispatch {
        family: 1,
        method: 1,
        request_id: 1,
        deadline_ms: 5000,
        correlation: vec![0; 16],
        trace: vec![0; 32],
        body_total: 9,
        body: b"challenge".to_vec(),
        extensions: Default::default(),
    };
    assert_eq!(d.encode_to_vec(), fixture!("messages.v1/dispatch.hex"));
    let r = DispatchResult {
        status: String::new(),
        body_total: 9,
        body: b"challenge".to_vec(),
        extensions: Default::default(),
    };
    assert_eq!(
        r.encode_to_vec(),
        fixture!("messages.v1/dispatch-result.hex")
    );
}

#[test]
fn ct_ext_89_fixture_headers_are_accepted_or_refused_as_named() {
    let h = frame::decode_header(
        &fixture!("frame-header.v1/dispatch-stream-1.hex"),
        frame::DEFAULT_MAX_BODY,
    )
    .expect("the dispatch header is valid");
    assert_eq!((h.frame_type, h.stream_id), (FrameType::Dispatch, 1));
    assert_eq!(
        h.body_len as usize,
        fixture!("messages.v1/dispatch.hex").len(),
        "the header frames the dispatch fixture"
    );
    assert_eq!(
        frame::decode_header(
            &fixture!("frame-header.v1/bad-magic-nvwk.hex"),
            frame::DEFAULT_MAX_BODY
        ),
        Err(FrameError::BadMagic)
    );
    assert_eq!(
        frame::decode_header(
            &fixture!("frame-header.v1/hello-over-64k.hex"),
            frame::HELLO_MAX
        ),
        Err(FrameError::BodyTooLarge)
    );
    assert_eq!(
        frame::decode_header(
            &fixture!("frame-header.v1/undefined-flag.hex"),
            frame::DEFAULT_MAX_BODY
        ),
        Err(FrameError::UndefinedFlags)
    );
}

/// S4.22 S2b-2: `CONFIG_APPLY` and a `REQUEST` header encode to the reference bytes, and their frame headers are
/// accepted on stream 0 and on the provider-opened stream 2.
#[test]
fn ct_ext_89_config_apply_and_request_encode_to_the_reference_bytes() {
    let c = ConfigApply {
        family: 0,
        generation: 3,
        body: b"sinks".to_vec(),
        extensions: Default::default(),
    };
    assert_eq!(c.encode_to_vec(), fixture!("messages.v1/config-apply.hex"));
    assert_eq!(
        ConfigApply::decode(fixture!("messages.v1/config-apply.hex").as_slice()).unwrap(),
        c
    );
    let mut correlation = vec![0u8; 16];
    correlation[15] = 1;
    let r = Dispatch {
        family: 0,
        method: 1,
        request_id: 1,
        deadline_ms: 5000,
        correlation,
        trace: vec![0; 32],
        body_total: 6,
        body: b"status".to_vec(),
        extensions: Default::default(),
    };
    assert_eq!(r.encode_to_vec(), fixture!("messages.v1/request.hex"));
    for (file, ty, stream, body) in [
        (
            fixture!("frame-header.v1/config-apply-stream-0.hex"),
            FrameType::ConfigApply,
            0,
            fixture!("messages.v1/config-apply.hex"),
        ),
        (
            fixture!("frame-header.v1/request-stream-2.hex"),
            FrameType::Request,
            2,
            fixture!("messages.v1/request.hex"),
        ),
    ] {
        let h = frame::decode_header(&file, frame::DEFAULT_MAX_BODY).unwrap();
        assert_eq!((h.frame_type, h.stream_id, h.flags), (ty, stream, 0));
        assert_eq!(h.body_len as usize, body.len());
    }
}
