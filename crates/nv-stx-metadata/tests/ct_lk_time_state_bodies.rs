//! SEAM-06 §3.15.2 / SEAM-03 §3.4.5: the infrastructure value bodies v1 TimePolicy (`0x0F`, `schema_id` 0x0603) and
//! TimeFrontier (`0x16`, 0x0604) against `schemas/records/lk/fixtures/time-state-bodies/v1/cases.hex`, which
//! `tools/fixture-ref/lk_time_state.py` lays by hand without a protobuf library (an oracle independent of the prost
//! mirror).
//!
//! - Every `ok` case decodes, holds the values the reference wrote (asserted here independently), and re-encodes byte
//!   for byte. The `bed-*` cases pass the body rules and are refused by `check_production` (nv-stx's condition 4).
//! - Every negative is `MD_VALUE_MALFORMED`.
//! - Non-vacuity: the case counts are asserted.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_metadata::MdCodecError;
use nv_stx_metadata::records::publication::{Body, decode_body};
use nv_stx_metadata::records::time_state::{
    RetentionHardening, TimeFrontier, TimePolicy, TimeSourceKind,
};

const CASES: &str =
    include_str!("../../../schemas/records/lk/fixtures/time-state-bodies/v1/cases.hex");

struct Case {
    name: String,
    message: String,
    expect: String,
    bytes: Vec<u8>,
}

fn cases() -> Vec<Case> {
    CASES
        .split("\n\n")
        .filter(|b| b.contains("# name: "))
        .map(|block| {
            let field = |k: &str| {
                block
                    .lines()
                    .find_map(|l| l.strip_prefix(&format!("# {k}: ")))
                    .unwrap_or_else(|| panic!("block without {k}"))
                    .to_owned()
            };
            let hex: String = block
                .lines()
                .filter(|l| !l.starts_with('#') && *l != "-")
                .collect();
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            Case {
                name: field("name"),
                message: field("message"),
                expect: field("expect"),
                bytes,
            }
        })
        .collect()
}

fn round_trip<B: Body>(c: &Case) -> B {
    let b: B = decode_body(&c.bytes).unwrap_or_else(|e| panic!("{} refused: {e:?}", c.name));
    assert_eq!(b.encode_to_vec(), c.bytes, "{} does not re-encode", c.name);
    b
}

fn refused<B: Body + std::fmt::Debug>(c: &Case) {
    match decode_body::<B>(&c.bytes) {
        Err(MdCodecError::ValueMalformed(_)) => {}
        other => panic!("{} must be MD_VALUE_MALFORMED, got {other:?}", c.name),
    }
}

#[test]
fn every_golden_case_holds() {
    let all = cases();
    let (mut ok, mut bad) = (0, 0);
    for c in &all {
        match (c.message.as_str(), c.expect.as_str()) {
            ("TimePolicy", "ok") => {
                let p: TimePolicy = round_trip(c);
                match c.name.as_str() {
                    "policy-two-nts-defaults" => {
                        assert_eq!(p.generation, 1);
                        assert_eq!(p.sources.len(), 2);
                        assert_eq!(p.sources[0].id, "cloudflare");
                        assert_eq!(p.sources[0].kind, TimeSourceKind::Nts as i32);
                        assert_eq!(p.sources[0].endpoint_ref, "time.cloudflare.com:4460");
                        assert_eq!(p.sources[1].id, "netnod");
                        assert_eq!(
                            (
                                p.min_agreeing_sources,
                                p.max_uncertainty_ms,
                                p.drift_bound_ppm
                            ),
                            (2, 2_000, 100)
                        );
                        assert_eq!(
                            (
                                p.sample_interval_ms,
                                p.evidence_max_age_ms,
                                p.max_forward_step_ms
                            ),
                            (32_000, 300_000, 60_000)
                        );
                        assert_eq!(
                            (
                                p.rollback_tolerance_ms,
                                p.max_peer_disagreement_ms,
                                p.block_view_max_age_ms
                            ),
                            (2_000, 5_000, 5_000)
                        );
                        assert_eq!(p.hardening, RetentionHardening::Baseline as i32);
                        p.check_production().unwrap();
                        // the reference bytes equal the Rust defaults' encoding
                        assert_eq!(
                            TimePolicy {
                                sources: p.sources.clone(),
                                ..TimePolicy::with_defaults(vec![])
                            },
                            p
                        );
                    }
                    "policy-strict-sixteen" => {
                        assert_eq!(
                            (p.generation, p.sources.len(), p.min_agreeing_sources),
                            (7, 16, 9)
                        );
                        assert_eq!(p.hardening, RetentionHardening::Strict as i32);
                        p.check_production().unwrap();
                    }
                    "bed-policy-test-clock" => {
                        assert_eq!(
                            p.sources[0].kind,
                            TimeSourceKind::DevelopmentTestClock as i32
                        );
                        assert!(
                            p.check_production().is_err(),
                            "a test clock never passes production"
                        );
                    }
                    n => panic!("unasserted ok case {n}"),
                }
                ok += 1;
            }
            ("TimeFrontier", "ok") => {
                let f: TimeFrontier = round_trip(c);
                assert_eq!(f.certified_by, (1u8..=16).collect::<Vec<_>>());
                match c.name.as_str() {
                    "frontier-production" => {
                        assert_eq!(
                            (f.hwm_lower_ms, f.generation, f.test_clock),
                            (1_794_268_800_000, 1, false)
                        );
                        f.check_production().unwrap();
                    }
                    "frontier-advanced" => {
                        assert_eq!((f.hwm_lower_ms, f.generation), (1_794_268_832_000, 2));
                        f.check_production().unwrap();
                    }
                    "bed-frontier-test-clock" => {
                        assert!(f.test_clock);
                        assert!(
                            f.check_production().is_err(),
                            "a test-clock frontier never passes production"
                        );
                    }
                    n => panic!("unasserted ok case {n}"),
                }
                ok += 1;
            }
            ("TimePolicy", "MD_VALUE_MALFORMED") => {
                refused::<TimePolicy>(c);
                bad += 1;
            }
            ("TimeFrontier", "MD_VALUE_MALFORMED") => {
                refused::<TimeFrontier>(c);
                bad += 1;
            }
            (m, e) => panic!("{}: unknown message/expect {m}/{e}", c.name),
        }
    }
    assert_eq!((ok, bad), (6, 22), "case counts");
}
