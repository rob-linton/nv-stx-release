//! CT-MD-65 (unit half, typing and fixed shapes): the SEAM-03 §3.16 LB adapter messages whose SEAM-02 types exist
//! (`LookupCredential`, `ReadTimeState`, `AppendMeterCheckpoint`, the `LookupLimits` answer). Every bound is accepted at
//! its limit and refused one past it; the bounds come from §3.16 and SEAM-07 §3.6.4, written out here by hand. The
//! typing half (nv-stx-metadata's only first-party dependencies are nv-stx-types and nv-stx-errors) is
//! `cargo xtask check-layers` / `check-deps`. The real-card half is NOT_AVAILABLE while the card is held.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_metadata::lb_adapter::{
    AppendMeterCheckpoint, LimitsAnswer, LookupCredential, QuotaScopeRef, TimeStateAnswer,
};
use nv_stx_types::generation::{EndpointGeneration, LimitsGeneration};
use nv_stx_types::id::{BucketId, EndpointId, NamespaceId, PrincipalId, ProducerId};

fn cred(akid: &[u8], date: &[u8; 8], region: &str) -> LookupCredential {
    LookupCredential {
        endpoint: EndpointId::from_bytes([0x15; 16]).unwrap(),
        endpoint_generation: EndpointGeneration::new(3).unwrap(),
        access_key_id: akid.to_vec(),
        date: *date,
        region: region.to_string(),
    }
}

#[test]
fn ct_md_65_lookup_credential_bounds_follow_seam_07() {
    // PRESERVE: a real-shaped request, the 128-byte and 32-byte limits, and empty key and region (no lower limit in
    // the SEAM-07 §3.6.4 bounds; an empty key gets the authority's "not found", not a shape refusal)
    assert!(
        cred(b"AKIDEXAMPLE0001", b"20261101", "us-east-1")
            .check_shape()
            .is_ok()
    );
    assert!(
        cred(&[b'A'; 128], b"20261101", &"r".repeat(32))
            .check_shape()
            .is_ok()
    );
    assert!(cred(b"", b"20261101", "").check_shape().is_ok());
    // DENY: one past each limit, a non-ASCII byte in either text, a date that is not eight digits
    let refused = [
        (
            "akid 129 bytes",
            cred(&[b'A'; 129], b"20261101", "us-east-1"),
        ),
        (
            "akid non-ASCII",
            cred(b"AKID\xC3\xA9", b"20261101", "us-east-1"),
        ),
        (
            "region 33 bytes",
            cred(b"AKID", b"20261101", &"r".repeat(33)),
        ),
        (
            "region non-ASCII",
            cred(b"AKID", b"20261101", "r\u{e9}gion"),
        ),
        ("date with a dash", cred(b"AKID", b"2026-111", "us-east-1")),
        (
            "date with a letter",
            cred(b"AKID", b"2026110X", "us-east-1"),
        ),
    ];
    for (name, c) in refused {
        let r = c.check_shape().expect_err(name);
        assert!(!r.is_evidence_rejection(), "{name}");
    }
}

/// CT-MD-65: `ReadTimeState` values reach nv-stx-lb byte-identical to the stored values, §3.5 header included.
#[test]
fn ct_md_65_time_state_answer_is_byte_identical_to_the_stored_values() {
    // stand-ins for stored values: "MD" magic, header bytes and a body; the adapter must not touch any of them
    let policy = [b"MD".as_slice(), &[1, 0x10, 0x0F, 1], &[0xAA; 40]].concat();
    let frontier = [b"MD".as_slice(), &[1, 0x10, 0x16, 1], &[0xBB; 33]].concat();
    let block = [b"MD".as_slice(), &[1, 0x10, 0x17, 1], &[0xCC; 7]].concat();
    let a = TimeStateAnswer::from_stored(&policy, &frontier, &block);
    assert_eq!(
        (a.time_policy, a.time_frontier, a.retention_expiry_block),
        (policy, frontier, block)
    );
}

fn meter(kind: u8, parts: Vec<Vec<u8>>) -> AppendMeterCheckpoint {
    AppendMeterCheckpoint {
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
        producer_id: ProducerId::from_bytes([0xA0; 16]).unwrap(),
        producer_kind: kind,
        producer_index: 0,
        boot_epoch: 1,
        seq: 7,
        parts,
    }
}

#[test]
fn ct_md_65_meter_checkpoint_kind_and_part_bounds() {
    // PRESERVE: kind 1 (LbRelay) with 52 parts of exactly 16 KiB; no parts is a shape §3.16 does not forbid
    assert!(meter(1, vec![vec![0; 16 * 1024]; 52]).check_shape().is_ok());
    assert!(meter(1, vec![]).check_shape().is_ok());
    // DENY, evidence: any other kind is SEAM-25's BIL_EVIDENCE_REJECTED
    for k in [0u8, 2, 255] {
        let r = meter(k, vec![vec![1]]).check_shape().unwrap_err();
        assert!(r.is_evidence_rejection(), "kind {k}");
    }
    // DENY, shape: 53 parts, or one part of 16 KiB + 1
    let r = meter(1, vec![vec![0; 1]; 53]).check_shape().unwrap_err();
    assert!(!r.is_evidence_rejection());
    let mut parts = vec![vec![0; 16]; 3];
    parts[1] = vec![0; 16 * 1024 + 1];
    assert!(meter(1, parts).check_shape().is_err());
}

#[test]
fn ct_md_65_limits_answer_dimensions_are_seam_21_codes() {
    let b = QuotaScopeRef::Bucket(BucketId::from_bytes([0x33; 16]).unwrap());
    let p = QuotaScopeRef::PrincipalInNamespace(PrincipalId::from_bytes([0x0F; 16]).unwrap());
    // (SEAM-21 slice 1) every term carries 1..=26 bytes of terms, so the third term is no longer empty
    let answer = |d: u16| LimitsAnswer {
        terms: vec![
            (QuotaScopeRef::Namespace, 0x0010, vec![1]),
            (b, d, vec![2]),
            (p, 0x0011, vec![3]),
        ],
        limits_generation: LimitsGeneration::new(9),
    };
    for d in [0x0010u16, 0x0011, 0x0012, 0x0013] {
        assert!(answer(d).check_shape().is_ok(), "{d:#06x}");
    }
    for d in [0x000Fu16, 0x0014, 0, 0xFFFF] {
        assert!(answer(d).check_shape().is_err(), "{d:#06x}");
    }
    // (SEAM-21 slice 1) PRESERVE: no generation (no document) and a 26-byte term. DENY: an empty or 27-byte term, a
    // scope's dimension twice, five terms
    let mut a = answer(0x0010);
    a.limits_generation = None;
    a.terms[0].2 = vec![2; 26];
    assert!(a.check_shape().is_ok());
    for t in [vec![], vec![2; 27]] {
        let mut a = answer(0x0010);
        a.terms[0].2 = t;
        assert!(a.check_shape().is_err());
    }
    let mut twice = answer(0x0010);
    twice.terms[1].0 = QuotaScopeRef::Namespace;
    assert!(twice.check_shape().is_err());
    let mut five = answer(0x0012);
    five.terms.push((b, 0x0013, vec![1]));
    assert!(five.check_shape().is_ok());
    five.terms.push((p, 0x0010, vec![1]));
    assert!(five.check_shape().is_err());
}
