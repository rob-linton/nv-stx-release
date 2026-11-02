//! CT-TEL-02: `TraceContext` v1 golden fixtures, the 32-byte size, no baggage path, and the W3C round trip
//! (SEAM-18 §3.13, §10).
//!
//! The fixtures under `schemas/telemetry/fixtures/trace-context-*` come from the independent reference
//! `tools/fixture-ref/telemetry/trace_ref.py`, which shares no code with this crate (M0 rule F24). Each golden must
//! decode here to exactly the reference's flattened field list, re-encode to identical bytes and give the reference's
//! `traceparent`. Each negative fixture must be refused with the reference's reason.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::fs;
use std::path::PathBuf;

use nv_stx_telemetry::trace::{SIZE, TraceError, TraceparentError};
use nv_stx_telemetry::{TraceContext, TraceScope, W3cTraceparent};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/telemetry/fixtures")
}

fn read_hex(name: &str) -> Vec<u8> {
    let text = fs::read_to_string(fixtures().join(name)).unwrap();
    let digits: String = text
        .lines()
        .map(|l| l.split('#').next().unwrap())
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn scope_name(s: TraceScope) -> &'static str {
    match s {
        TraceScope::System => "system",
        TraceScope::Node => "node",
        TraceScope::Tenant => "tenant",
        TraceScope::Namespace => "namespace",
    }
}

/// The reference's flattened form of a decoded context.
fn flatten(c: &TraceContext) -> String {
    format!(
        "sampled={}\ndev_forced={}\nparent_untrusted={}\nscope={}\ntrace_id={}\nparent_span_id={}\nsample_rate_ppm={}\n\
         traceparent={}\n",
        c.flags.sampled,
        c.flags.dev_forced,
        c.flags.parent_untrusted,
        scope_name(c.scope),
        hex(&c.trace_id),
        hex(&c.parent_span_id),
        c.sample_rate_ppm,
        c.traceparent(),
    )
}

fn reason(e: TraceError) -> &'static str {
    match e {
        TraceError::Length => "Length",
        TraceError::UnknownVersion => "UnknownVersion",
        TraceError::ReservedFlag => "ReservedFlag",
        TraceError::UnknownScope => "UnknownScope",
        TraceError::ReservedByte => "ReservedByte",
    }
}

const POSITIVE: [&str; 3] = ["basic", "flags-all", "max"];
const NEGATIVE: [&str; 6] = [
    "short",
    "long",
    "version-2",
    "flag-bit3",
    "scope-4",
    "reserved-1",
];

#[test]
fn ct_tel_02_golden_contexts_decode_reencode_and_render() {
    for name in POSITIVE {
        let bytes = read_hex(&format!("trace-context-{name}.hex"));
        let want = fs::read_to_string(fixtures().join(format!("trace-context-{name}.expect.txt")))
            .unwrap();
        let c = TraceContext::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(flatten(&c), want, "{name}");
        assert_eq!(c.encode().as_slice(), bytes.as_slice(), "{name} re-encode");
        // The traceparent parses back to the same ids and sampled bit (W3C round trip).
        let w = W3cTraceparent::parse(&c.traceparent()).unwrap();
        assert_eq!(
            (w.trace_id, w.parent_id, w.sampled),
            (c.trace_id, c.parent_span_id, c.flags.sampled)
        );
        assert_eq!(w.to_string(), c.traceparent());
    }
}

#[test]
fn ct_tel_02_negative_fixtures_are_refused_for_their_reason() {
    for name in NEGATIVE {
        let bytes = read_hex(&format!("trace-context-{name}.hex"));
        let want = fs::read_to_string(fixtures().join(format!("trace-context-{name}.expect.txt")))
            .unwrap();
        let e = TraceContext::decode(&bytes).expect_err(name);
        assert_eq!(format!("reject={}\n", reason(e)), want, "{name}");
    }
    // PRESERVE: the case each negative was derived from is accepted.
    assert!(TraceContext::decode(&read_hex("trace-context-basic.hex")).is_ok());
}

#[test]
fn ct_tel_02_size_is_exactly_32_and_no_heap_value_fits() {
    assert_eq!(SIZE, 32);
    let c = TraceContext::decode(&read_hex("trace-context-basic.hex")).unwrap();
    assert_eq!(c.encode().len(), 32);
    // Copy rules out String, Vec or map fields: no baggage can ride along (INV-TEL-46).
    fn is_copy<T: Copy>(_: &T) {}
    is_copy(&c);
    for n in [0usize, 1, 31, 33, 64] {
        assert_eq!(
            TraceContext::decode(&vec![1u8; n]),
            Err(TraceError::Length),
            "{n}"
        );
    }
}

#[test]
fn ct_tel_02_every_single_bit_flip_is_refused_or_changes_the_value() {
    let good = read_hex("trace-context-basic.hex");
    let base = TraceContext::decode(&good).unwrap();
    for i in 0..good.len() {
        for bit in 0..8 {
            let mut m = good.clone();
            m[i] ^= 1 << bit;
            if let Ok(c) = TraceContext::decode(&m) {
                assert_ne!(c, base, "flip byte {i} bit {bit} decoded to the same value");
            }
        }
    }
}

#[test]
fn ct_tel_02_w3c_parser_refuses_other_forms() {
    let good = "00-0123456789abcdef0011223344556677-a1b2c3d4e5f60718-01";
    let w = W3cTraceparent::parse(good).unwrap();
    assert!(w.sampled);
    assert_eq!(w.to_string(), good);
    assert!(
        !W3cTraceparent::parse("00-0123456789abcdef0011223344556677-a1b2c3d4e5f60718-00")
            .unwrap()
            .sampled
    );
    for (bad, want) in [
        (
            "00-0123456789ABCDEF0011223344556677-a1b2c3d4e5f60718-01",
            TraceparentError::Hex,
        ),
        (
            "ff-0123456789abcdef0011223344556677-a1b2c3d4e5f60718-01",
            TraceparentError::Version,
        ),
        (
            "01-0123456789abcdef0011223344556677-a1b2c3d4e5f60718-01",
            TraceparentError::Version,
        ),
        (
            "00-00000000000000000000000000000000-a1b2c3d4e5f60718-01",
            TraceparentError::ZeroId,
        ),
        (
            "00-0123456789abcdef0011223344556677-0000000000000000-01",
            TraceparentError::ZeroId,
        ),
        (
            "00-0123456789abcdef0011223344556677-a1b2c3d4e5f60718-02",
            TraceparentError::Flags,
        ),
        (
            "00-0123456789abcdef001122334455667-a1b2c3d4e5f60718-01",
            TraceparentError::Shape,
        ),
        (
            "00-0123456789abcdef0011223344556677-a1b2c3d4e5f6071-01",
            TraceparentError::Shape,
        ),
        (
            "00-0123456789abcdef0011223344556677-a1b2c3d4e5f60718-01-extra",
            TraceparentError::Shape,
        ),
        (
            "00-0123456789abcdef0011223344556677-a1b2c3d4e5f60718",
            TraceparentError::Shape,
        ),
        (
            "00-0123456789abcdef0011223344556677-a1b2c3d4e5f6071g-01",
            TraceparentError::Hex,
        ),
        ("", TraceparentError::Shape),
    ] {
        assert_eq!(W3cTraceparent::parse(bad), Err(want), "{bad}");
    }
}
