//! CT-TR-05 (SEAM-09 §10, golden-fixture, M0): window header v1 encode/decode against the independent reference
//! vectors `schemas/formats/fixtures/transport-window-header.v1/cases.tsv` (written by
//! `tools/fixture-ref/transport_window_header.py` from the §3.13 table, never from this codec).
#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_transport::window::{HeaderError, WindowHeader};

const CASES: &str =
    include_str!("../../../schemas/formats/fixtures/transport-window-header.v1/cases.tsv");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("fixture hex"))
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

fn reason(e: HeaderError) -> &'static str {
    match e {
        HeaderError::Short => "Short",
        HeaderError::BadMagic => "BadMagic",
        HeaderError::UnknownVersion(_) => "UnknownVersion",
        HeaderError::BadHeaderLen(_) => "BadHeaderLen",
        HeaderError::UnknownRequiredFlag(_) => "UnknownRequiredFlag",
        HeaderError::BadClass(_) => "BadClass",
        HeaderError::Oversize { .. } => "Oversize",
        HeaderError::CrcWithoutFlag => "CrcWithoutFlag",
    }
}

#[test]
fn ct_tr_05_window_header_golden() {
    let (mut ok, mut err) = (0, 0);
    for line in CASES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 4, "malformed fixture line: {line}");
        let (name, window, bytes, expect) = (
            cols[0],
            cols[1].parse::<u32>().expect("window"),
            hex(cols[2]),
            cols[3],
        );
        let got = WindowHeader::decode(&bytes, window);
        if let Some(e) = expect.strip_prefix("err ") {
            let got = got.expect_err(name);
            assert_eq!(reason(got), e, "{name}");
            err += 1;
        } else {
            let h = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(u64::from(h.flags), field(expect, "flags"), "{name}");
            assert_eq!(h.stream_id, field(expect, "stream_id"), "{name}");
            assert_eq!(h.execution_gen, field(expect, "execution_gen"), "{name}");
            assert_eq!(
                u64::from(h.window_seq),
                field(expect, "window_seq"),
                "{name}"
            );
            assert_eq!(u64::from(h.class), field(expect, "class"), "{name}");
            assert_eq!(h.logical_offset, field(expect, "logical_offset"), "{name}");
            assert_eq!(
                u64::from(h.payload_len),
                field(expect, "payload_len"),
                "{name}"
            );
            assert_eq!(u64::from(h.crc32c), field(expect, "crc32c"), "{name}");
            // Re-encoding reproduces the reference bytes exactly.
            assert_eq!(h.encode().to_vec(), bytes, "{name}: re-encode");
            ok += 1;
        }
    }
    // Non-vacuity: both halves are exercised.
    assert!(ok >= 7 && err >= 16, "ok={ok} err={err}");
}
