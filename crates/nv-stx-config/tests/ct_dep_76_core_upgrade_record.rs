//! CT-DEP-76: the `0x8041 CoreUpgrade` payload codec (SEAM-19 §3.18.1, INV-DEP-62) against the golden vectors of
//! the independent reference `tools/fixture-ref/core_upgrade_ref.py`, plus the document oracles for the state codes
//! (SEAM-19 §3.18.1) and the check name codes (SEAM-17's plan-check partition).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::num::{NonZeroU32, NonZeroU64};

use nv_stx_config::upgrade_record::{
    CHECK_NAMES, CheckResult, CoreUpgradeRecord, DETAIL_MAX_BYTES, Drain, PAYLOAD_VERSION,
    PlanCheckRecord, RecordError, StateCode, decode, encode,
};
use nv_stx_types::id::OperationId;

const VECTORS: &str = include_str!("vectors/core-upgrade-v1.txt");

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length in {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The vectors' byte field: "+"-joined parts, each lowercase hex or `<hh>*<n>` (n copies of byte hh).
fn unpack(field: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for part in field.split('+') {
        match part.split_once('*') {
            Some((b, n)) => {
                let byte = hex(b);
                assert_eq!(byte.len(), 1, "run part {part}");
                out.extend(std::iter::repeat_n(byte[0], n.parse::<usize>().unwrap()));
            }
            None => out.extend(hex(part)),
        }
    }
    out
}

struct Vector {
    kind: String,
    label: String,
    arg: String,
    bytes: Vec<u8>,
}

fn vectors() -> Vec<Vector> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            assert_eq!(f.len(), 4, "vector line {l}");
            Vector {
                kind: f[0].to_owned(),
                label: f[1].to_owned(),
                arg: f[2].to_owned(),
                bytes: unpack(f[3]),
            }
        })
        .collect()
}

#[test]
fn ct_dep_76_preserve_accept_vectors_round_trip() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "accept") {
        let rec = decode(&v.bytes, PAYLOAD_VERSION)
            .unwrap_or_else(|e| unreachable!("{}: refused as {e}", v.label));
        assert_eq!(
            u64::from(rec.state.code()),
            v.arg.parse::<u64>().unwrap(),
            "{}: state",
            v.label
        );
        assert_eq!(
            encode(&rec).unwrap(),
            v.bytes,
            "{}: re-encoding differs",
            v.label
        );
        n += 1;
    }
    // every state, the drain and detail bounds, core generation 0, config generation 0 (XO ruling on SEAM-17,
    // 9 November 2026: no config applied) and each loaded-digest variant (SEAM-19 CT-DEP-76)
    // (20 since q134's superseded_by_loaded, code 13, XO 22 November 2026)
    assert_eq!(n, 20, "accept vectors read");
}

#[test]
fn ct_dep_76_preserve_covers_every_state_and_the_optional_digest_both_ways() {
    let recs: Vec<CoreUpgradeRecord> = vectors()
        .iter()
        .filter(|v| v.kind == "accept")
        .map(|v| decode(&v.bytes, PAYLOAD_VERSION).unwrap())
        .collect();
    for s in StateCode::ALL {
        assert!(
            recs.iter().any(|r| r.state == s),
            "no accept vector for {}",
            s.name()
        );
    }
    for s in [
        StateCode::FailedAfterBoundary,
        StateCode::ActivationUncertain,
        StateCode::RevertedUncommitted,
    ] {
        for present in [true, false] {
            assert!(
                recs.iter()
                    .any(|r| r.state == s && r.loaded_digest_after_restart.is_some() == present),
                "{}: no vector with loaded digest present={present}",
                s.name()
            );
        }
    }
    let detail = recs
        .iter()
        .flat_map(|r| r.checks.iter())
        .filter_map(|c| c.detail.as_ref())
        .map(String::len)
        .max();
    assert_eq!(detail, Some(DETAIL_MAX_BYTES));
    assert!(recs.iter().any(|r| r.drain
        == Drain::Required {
            deadline_s: NonZeroU32::MAX
        }));
}

#[test]
fn ct_dep_76_deny_refuse_vectors_by_class() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse") {
        let got = decode(&v.bytes, PAYLOAD_VERSION);
        let class = got.as_ref().map_err(RecordError::class);
        assert_eq!(class, Err(v.arg.as_str()), "{}: got {got:?}", v.label);
        n += 1;
    }
    assert!(n >= 40, "refuse vectors read: {n}");
}

#[test]
fn ct_dep_76_deny_unknown_payload_version_is_typed() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse-version") {
        let version = v.arg.parse::<u16>().unwrap();
        assert_eq!(
            decode(&v.bytes, version),
            Err(RecordError::UnknownPayloadVersion(version)),
            "{}",
            v.label
        );
        // the same bytes are a valid version-1 payload, so only the version refused them
        assert!(decode(&v.bytes, PAYLOAD_VERSION).is_ok(), "{}", v.label);
        n += 1;
    }
    assert_eq!(n, 2);
}

fn planned() -> CoreUpgradeRecord {
    CoreUpgradeRecord {
        upgrade_id: OperationId::from_bytes([7; 16]).unwrap(),
        to_digest: [1; 32],
        from_digest: [2; 32],
        expected_core_generation: 4,
        expected_config_generation: 1,
        expected_development_epoch: NonZeroU64::MIN,
        state: StateCode::Planned,
        dep_code: None,
        drain: Drain::NotRequired,
        checks: std::array::from_fn(|_| PlanCheckRecord {
            result: CheckResult::Pass,
            detail: None,
        }),
        loaded_digest_after_restart: None,
    }
}

#[test]
fn ct_dep_76_deny_encode_refuses_what_decode_refuses() {
    // PRESERVE: the base record encodes and decodes back to itself.
    let base = planned();
    assert_eq!(
        decode(&encode(&base).unwrap(), PAYLOAD_VERSION).unwrap(),
        base
    );
    let broken: Vec<(&str, CoreUpgradeRecord)> = vec![
        (
            "dep_code on planned",
            CoreUpgradeRecord {
                dep_code: Some("DEP_X".into()),
                ..planned()
            },
        ),
        (
            "failed state without dep_code",
            CoreUpgradeRecord {
                state: StateCode::FailedAfterBoundary,
                ..planned()
            },
        ),
        (
            "lowercase dep_code",
            CoreUpgradeRecord {
                state: StateCode::FailedBeforeBoundary,
                dep_code: Some("dep_x".into()),
                ..planned()
            },
        ),
        (
            "bare DEP_ prefix",
            CoreUpgradeRecord {
                state: StateCode::FailedBeforeBoundary,
                dep_code: Some("DEP_".into()),
                ..planned()
            },
        ),
        (
            "loaded digest on planned",
            CoreUpgradeRecord {
                loaded_digest_after_restart: Some([1; 32]),
                ..planned()
            },
        ),
        (
            "completed without loaded digest",
            CoreUpgradeRecord {
                state: StateCode::Completed,
                ..planned()
            },
        ),
        ("empty detail", {
            let mut r = planned();
            r.checks[0].detail = Some(String::new());
            r
        }),
        ("1025-byte detail", {
            let mut r = planned();
            r.checks[5].detail = Some("x".repeat(DETAIL_MAX_BYTES + 1));
            r
        }),
    ];
    for (what, r) in broken {
        assert!(
            matches!(encode(&r), Err(RecordError::Rule(_))),
            "encode accepted: {what}"
        );
    }
}

/// SEAM-02 INV-DM-24 (nv-stx's #459 review): `upgrade_id` is an `OperationId`, so an all-zero one is refused, while
/// the same payload with a non-zero ID decodes to that ID.
#[test]
fn ct_dep_76_deny_all_zero_upgrade_id() {
    let zero = vectors()
        .into_iter()
        .find(|v| v.label == "upgrade-id-zero")
        .unwrap();
    assert_eq!(zero.arg, "Rule");
    assert_eq!(
        decode(&zero.bytes, PAYLOAD_VERSION),
        Err(RecordError::Rule(
            "upgrade_id is all-zero, not an OperationId"
        ))
    );
    // PRESERVE: the reference's planned vector carries bytes 1..=16 and decodes to exactly that OperationId.
    let planned = vectors()
        .into_iter()
        .find(|v| v.label == "planned")
        .unwrap();
    let rec = decode(&planned.bytes, PAYLOAD_VERSION).unwrap();
    let want: [u8; 16] = std::array::from_fn(|i| u8::try_from(i + 1).unwrap());
    assert_eq!(rec.upgrade_id.as_bytes(), &want);
}

#[test]
fn ct_dep_76_deny_encode_never_writes_past_the_decode_cap() {
    let failed = |len: usize| CoreUpgradeRecord {
        state: StateCode::FailedBeforeBoundary,
        dep_code: Some(format!("DEP_{}", "A".repeat(len))),
        ..planned()
    };
    // PRESERVE: a long but in-cap dep_code round-trips.
    let ok = encode(&failed(60_000)).unwrap();
    assert_eq!(decode(&ok, PAYLOAD_VERSION).unwrap(), failed(60_000));
    // DENY: one whose payload would pass MAX_CAP (65 536, the journal payload_len bound) is refused by encode, as
    // decode refuses those bytes.
    let refused = encode(&failed(70_000));
    assert!(
        matches!(refused, Err(RecordError::Malformed(e)) if e.class() == "TooLarge"),
        "encode wrote an over-cap payload: {:?}",
        refused.map(|b| b.len())
    );
}

/// The rows between `<!-- <marker>:start -->` and `<!-- <marker>:end -->` of a seam document, split into cells.
fn table(doc: &str, marker: &str) -> Vec<Vec<String>> {
    let path = format!(
        "{}/../../PLANS/architecture/seams/{doc}",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap();
    let start = format!("<!-- {marker}:start -->");
    let end = format!("<!-- {marker}:end -->");
    let body = text
        .split(&start)
        .nth(1)
        .unwrap()
        .split(&end)
        .next()
        .unwrap();
    body.lines()
        .filter(|l| l.starts_with('|') && !l.starts_with("|---"))
        .skip(1) // the header row
        .map(|l| {
            l.trim_matches('|')
                .split('|')
                .map(|c| c.trim().trim_matches('`').to_owned())
                .collect()
        })
        .collect()
}

#[test]
fn ct_dep_76_oracle_state_codes_equal_seam_19_table() {
    let rows = table("SEAM-19-deployment-runtime.md", "core-upgrade-state-codes");
    assert_eq!(rows.len(), StateCode::ALL.len());
    for (row, s) in rows.iter().zip(StateCode::ALL) {
        assert_eq!(row[0], s.code().to_string(), "code of {}", s.name());
        assert_eq!(row[1], s.name());
        assert_eq!(
            row[2] == "yes",
            s.boundary_passed(),
            "boundary of {}",
            s.name()
        );
        assert_eq!(StateCode::from_code(u64::from(s.code())), Some(s));
    }
    assert_eq!(StateCode::from_code(0), None);
    // 13 is superseded_by_loaded since q134 (XO 22 November 2026); the first free code stays refused
    assert_eq!(StateCode::from_code(14), None);
}

/// q134 (XO 22 November 2026): the one meaning of "settled". ALLOW: completed, cancelled, failed_before_boundary,
/// reverted_uncommitted and superseded_by_loaded. DENY: activation_uncertain and failed_after_boundary await the
/// self-settle, and planned and the in-flight states are not settled. superseded_by_loaded passed the boundary,
/// carries no dep_code and requires its loaded digest.
#[test]
fn ct_dep_76_settled_is_one_list_and_superseded_by_loaded_is_settled() {
    use nv_stx_config::upgrade_record::Presence;
    let settled: Vec<&str> = StateCode::ALL
        .into_iter()
        .filter(|s| s.is_settled())
        .map(StateCode::name)
        .collect();
    assert_eq!(
        settled,
        [
            "completed",
            "cancelled",
            "failed_before_boundary",
            "reverted_uncommitted",
            "superseded_by_loaded"
        ]
    );
    let s = StateCode::SupersededByLoaded;
    assert_eq!((s.code(), s.name()), (13, "superseded_by_loaded"));
    assert!(s.boundary_passed() && !s.is_failed());
    assert_eq!(s.loaded_digest(), Presence::Required);
}

#[test]
fn ct_dep_76_oracle_check_codes_equal_seam_17_partition_order() {
    let rows = table("SEAM-17-management-api.md", "plan-check-partition");
    let names: Vec<&str> = rows.iter().map(|r| r[0].as_str()).collect();
    assert_eq!(names, CHECK_NAMES);
}
