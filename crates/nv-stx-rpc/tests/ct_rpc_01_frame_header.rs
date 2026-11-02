//! CT-RPC-01 (SEAM-08 §10, golden-fixture), frame-header half: the `nvrpc/1` 24-byte header against the independent
//! reference vectors `schemas/rpc/v1/fixtures/frame-header.v1/cases.tsv` (written by `tools/fixture-ref/nvrpc_frame.py`
//! from the §3.3 tables, never from this codec; M0 rule F24). The message bodies' half arrives with the protobuf
//! schemas.
#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_rpc::frame::{DecodeLimits, FrameHeader, FrameType, HEADER_LEN, decode_datagram};

const CASES: &str = include_str!("../../../schemas/rpc/v1/fixtures/frame-header.v1/cases.tsv");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2).expect("even hex"), 16).expect("fixture hex"))
        .collect()
}

fn field(expect: &str, key: &str) -> u64 {
    expect
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix(key).and_then(|v| v.strip_prefix('=')))
        .unwrap_or_else(|| panic!("fixture field {key} missing"))
        .parse()
        .expect("fixture number")
}

#[test]
fn ct_rpc_01_frame_header_golden_fixtures() {
    let mut ok = 0usize;
    let mut reasons = std::collections::BTreeSet::new();
    let mut types = std::collections::BTreeSet::new();
    for line in CASES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let cols: Vec<&str> = line.split('\t').collect();
        let [name, max_body, inline, header, expect] = cols[..] else {
            panic!("bad fixture line {line:?}");
        };
        let limits = DecodeLimits {
            max_body: max_body.parse().expect("max_body"),
            inline_payload: inline == "1",
        };
        let raw: [u8; HEADER_LEN] = hex(header).try_into().expect("24-byte header");
        let got = FrameHeader::decode(&raw, limits);
        if let Some(reason) = expect.strip_prefix("err ") {
            let e = got.expect_err(name);
            assert_eq!(e.name(), reason, "{name}");
            reasons.insert(reason.to_owned());
        } else {
            let h = got.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                u64::from(h.frame_type() as u8),
                field(expect, "type"),
                "{name}"
            );
            assert_eq!(u64::from(h.flags()), field(expect, "flags"), "{name}");
            assert_eq!(h.stream_id(), field(expect, "stream_id"), "{name}");
            assert_eq!(u64::from(h.body_len()), field(expect, "body_len"), "{name}");
            assert_eq!(h.encode(), raw, "{name} re-encodes byte-exact");
            let rebuilt = FrameHeader::new(
                h.frame_type(),
                h.flags(),
                h.stream_id(),
                h.body_len(),
                limits,
            )
            .unwrap_or_else(|e| panic!("{name}: the writer refuses what the reader accepts: {e}"));
            assert_eq!(rebuilt, h, "{name}");
            // The same header as a datagram with its body, through the SOCK_SEQPACKET path.
            let mut dgram = raw.to_vec();
            dgram.resize(HEADER_LEN + h.body_len() as usize, 0x5A);
            let (dh, body) =
                decode_datagram(&dgram, limits).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!((dh, body.len()), (h, h.body_len() as usize), "{name}");
            types.insert(h.frame_type() as u8);
            ok += 1;
        }
    }
    assert!(ok >= 20, "{ok} accepted cases");
    for r in [
        "BadMagic",
        "VersionUnsupported",
        "UnknownType",
        "UndefinedFlags",
        "WrongStream",
        "BodyTooLarge",
        "ReservedNonZero",
    ] {
        assert!(reasons.contains(r), "no fixture for {r}");
    }
    for t in FrameType::ALL {
        assert!(types.contains(&(t as u8)), "no accepted fixture for {t:?}");
    }
}
