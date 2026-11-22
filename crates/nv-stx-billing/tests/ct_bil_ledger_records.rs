//! SEAM-25 §3.11/§3.24 intake ledger record bodies (CT-BIL-08 unit part): [`nv_stx_billing::records`] encodes the
//! golden samples to the bytes the independent Python reference (`tools/fixture-ref/bil_ledger_records.py`, which lays
//! proto3 wire bytes from the `.proto` files) wrote and decodes them back, and refuses every `bad-` case with
//! `MD_VALUE_MALFORMED`; the schema IDs are the first of SEAM-25's `0x19xx` range (OD-BIL-12).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use nv_stx_billing::Quantity;
use nv_stx_billing::records::{
    CursorKey, GAP_RECORD_SCHEMA_ID, GapRecord, INTAKE_CURSOR_SCHEMA_ID, INTERVAL_USAGE_SCHEMA_ID,
    IntakeCursor, IntervalUsage, MAX_VALUE_BYTES, RecordError, USAGE_BATCH_SCHEMA_ID, UsageBatch,
    UsageRow, decode_gap_record, decode_intake_cursor, decode_interval_usage, decode_usage_batch,
    encode_gap_record, encode_intake_cursor, encode_interval_usage, encode_usage_batch,
};
use nv_stx_errors::registry::lookup_name;
use nv_stx_types::id::ProducerId;

const GOLDEN: &str = include_str!("../../../schemas/records/bil/fixtures/ledger/v1-golden.txt");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cases() -> Vec<(String, String, Vec<u8>)> {
    GOLDEN
        .lines()
        .filter(|l| l.starts_with("case "))
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f[1].to_owned(), f[2].to_owned(), hex(f[3]))
        })
        .collect()
}

fn golden(body: &str, name: &str) -> Vec<u8> {
    cases()
        .into_iter()
        .find(|(b, n, _)| b == body && n == name)
        .unwrap_or_else(|| panic!("no case {body} {name}"))
        .2
}

const B: [u8; 16] = [0xB1; 16];
const P: [u8; 16] = [0xAC; 16];
const Q: [u8; 16] = [0x9D; 16];
const EPOCH: u64 = (7 << 32) | 0xDEAD_BEEF;

fn row(
    interval: u64,
    meter: u32,
    bucket: &[u8],
    kind: u32,
    principal: &[u8],
    q: &str,
    l: i64,
) -> UsageRow {
    UsageRow {
        interval_start_ms: interval,
        meter_ordinal: meter,
        bucket_id: bucket.to_vec(),
        principal_kind: kind,
        principal_id: principal.to_vec(),
        quantity: q.to_owned(),
        level_delta: l,
    }
}

#[test]
fn schema_ids_are_the_first_of_the_seam_25_range() {
    // SEAM-25 OD-BIL-12: 0x1900-0x19FF, high byte = seam number; xx01 is a range's first allocation
    let ids = [
        INTAKE_CURSOR_SCHEMA_ID,
        USAGE_BATCH_SCHEMA_ID,
        INTERVAL_USAGE_SCHEMA_ID,
        GAP_RECORD_SCHEMA_ID,
    ];
    assert_eq!(ids, [0x1901, 0x1902, 0x1903, 0x1904]);
}

#[test]
fn intake_cursor_round_trips_the_golden_bytes() {
    let partition = IntakeCursor {
        cursor_kind: 1,
        last_applied_order: 4_242,
        last_applied_seq: 0,
        last_interval_end_ms: 0,
        r#final: false,
    };
    let producer = IntakeCursor {
        cursor_kind: 2,
        last_applied_order: 0,
        last_applied_seq: 42,
        last_interval_end_ms: 1_790_812_860_000,
        r#final: true,
    };
    for (name, v) in [("ok-partition", partition), ("ok-producer", producer)] {
        let g = golden("IntakeCursor", name);
        assert_eq!(encode_intake_cursor(&v).unwrap(), g, "{name}");
        assert_eq!(decode_intake_cursor(&g).unwrap(), v, "{name}");
    }
}

#[test]
fn usage_batch_round_trips_the_golden_bytes() {
    let v = UsageBatch {
        cursor_kind: 2,
        from_position: 41,
        to_position: 42,
        rows: vec![
            row(
                1_790_812_800_000,
                1,
                &B,
                1,
                &P,
                "-18000000000000",
                -5_000_000,
            ),
            row(
                1_790_812_800_000,
                0x10,
                &B,
                2,
                &[],
                &i128::MAX.to_string(),
                0,
            ),
            row(1_790_816_400_000, 0x10, &[], 1, &P, "3", 0),
        ],
        rows_digest: (0..32).collect(),
    };
    let g = golden("UsageBatch", "ok-rows");
    assert_eq!(encode_usage_batch(&v).unwrap(), g);
    assert_eq!(decode_usage_batch(&g).unwrap(), v);
    // the digest input is the rows field alone: the golden bytes from the first row's tag to the digest's tag
    let rows_start = 6; // 08 02 10 29 18 2a
    let digest_len = 2 + 32;
    assert_eq!(
        v.digest_input(),
        g[rows_start..g.len() - digest_len].to_vec()
    );
}

#[test]
fn interval_usage_and_gap_record_round_trip_the_golden_bytes() {
    let level = IntervalUsage {
        quantity: "386547056640000000".to_owned(),
        level_delta: 107_374_182_400,
    };
    let g = golden("IntervalUsage", "ok-level");
    assert_eq!(encode_interval_usage(&level).unwrap(), g);
    assert_eq!(decode_interval_usage(&g).unwrap(), level);
    let zero = IntervalUsage::zero();
    assert_eq!(
        encode_interval_usage(&zero).unwrap(),
        golden("IntervalUsage", "ok-zero")
    );

    let restart = GapRecord {
        reason: 1,
        from_ms: 1_790_812_860_000,
        to_ms: 1_790_812_980_000,
        reset_seen: true,
        producer_id: Q.to_vec(),
        boot_epoch: EPOCH,
    };
    let restore = GapRecord {
        reason: 6,
        from_ms: 1_790_820_000_000,
        to_ms: 0,
        reset_seen: false,
        producer_id: Vec::new(),
        boot_epoch: 0,
    };
    for (name, v) in [
        ("ok-producer-restart", restart),
        ("ok-restore-rebaseline", restore),
    ] {
        let g = golden("GapRecord", name);
        assert_eq!(encode_gap_record(&v).unwrap(), g, "{name}");
        assert_eq!(decode_gap_record(&g).unwrap(), v, "{name}");
    }
}

#[test]
fn every_bad_case_is_refused_and_every_ok_case_re_encodes() {
    let mut bad = 0;
    for (body, name, bytes) in cases() {
        let reencoded: Result<Vec<u8>, RecordError> = match body.as_str() {
            "IntakeCursor" => decode_intake_cursor(&bytes).and_then(|v| encode_intake_cursor(&v)),
            "UsageBatch" => decode_usage_batch(&bytes).and_then(|v| encode_usage_batch(&v)),
            "IntervalUsage" => {
                decode_interval_usage(&bytes).and_then(|v| encode_interval_usage(&v))
            }
            "GapRecord" => decode_gap_record(&bytes).and_then(|v| encode_gap_record(&v)),
            other => panic!("unknown body {other}"),
        };
        if name.starts_with("ok-") {
            assert_eq!(reencoded.unwrap(), bytes, "{body} {name}");
        } else {
            let e = reencoded.expect_err(&format!("{body} {name} must be refused"));
            assert_eq!(e.code(), "MD_VALUE_MALFORMED", "{body} {name}");
            bad += 1;
        }
    }
    assert!(bad >= 20, "{bad} refusal cases");
    assert!(lookup_name("MD_VALUE_MALFORMED").is_some());
}

#[test]
fn decode_refuses_garbage_and_oversize_and_encode_refuses_what_decode_would() {
    assert!(decode_gap_record(&[0xFF, 0xFF, 0xFF]).is_err());
    assert!(decode_usage_batch(&vec![0; MAX_VALUE_BYTES + 1]).is_err());
    // encode applies the same rules: a non-canonical quantity never reaches the store
    let bad = IntervalUsage {
        quantity: "1e3".to_owned(),
        level_delta: 0,
    };
    assert!(encode_interval_usage(&bad).is_err());
    // prost's Default has an empty quantity, which is not a number
    assert!(encode_interval_usage(&IntervalUsage::default()).is_err());
}

#[test]
fn interval_usage_add_is_exact_and_checked() {
    let mut u = IntervalUsage::zero();
    u.add(Quantity(i128::MAX - 1), 3).unwrap();
    u.add(Quantity(1), -1).unwrap();
    assert_eq!(u.quantity, i128::MAX.to_string());
    assert_eq!(u.level_delta, 2);
    assert_eq!(u.add(Quantity(1), 0), Err("BIL_ARITHMETIC_OVERFLOW"));
    assert_eq!(
        u.quantity,
        i128::MAX.to_string(),
        "a refused add changes nothing"
    );
}

#[test]
fn quantity_canonical_form() {
    for (s, v) in [
        ("0", 0),
        ("-1", -1),
        ("42", 42),
        ("-170141183460469231731687303715884105728", i128::MIN),
    ] {
        assert_eq!(Quantity::parse_canonical(s).unwrap(), Quantity(v), "{s}");
        assert_eq!(Quantity(v).canonical(), s);
    }
    for s in ["", "-", "-0", "+1", "01", " 1", "1 ", "1.0", "1e3", "0x1"] {
        assert_eq!(
            Quantity::parse_canonical(s).unwrap_err().code(),
            "BIL_NUMBER_FORM",
            "{s:?}"
        );
    }
    assert_eq!(
        Quantity::parse_canonical("170141183460469231731687303715884105728")
            .unwrap_err()
            .code(),
        "BIL_ARITHMETIC_OVERFLOW"
    );
}

#[test]
fn cursor_keys_round_trip_and_sort_a_producers_epochs_by_boot_seq() {
    let producer = ProducerId::from_bytes(Q).unwrap();
    let k = CursorKey::Producer {
        producer,
        boot_epoch: EPOCH,
    };
    assert_eq!(k.kind(), 2);
    let bytes = k.key_bytes();
    assert_eq!(bytes.len(), 24);
    assert_eq!(CursorKey::from_parts(2, &bytes).unwrap(), k);
    let later = CursorKey::Producer {
        producer,
        boot_epoch: 8 << 32,
    };
    assert!(bytes < later.key_bytes(), "epochs sort by boot_seq");
    assert_eq!(
        CursorKey::from_parts(1, &[0x01, 0x02]).unwrap(),
        CursorKey::Partition(0x0102)
    );
    assert!(CursorKey::from_parts(1, &[1]).is_err());
    assert!(CursorKey::from_parts(2, &[0; 24]).is_err());
    assert!(CursorKey::from_parts(3, &[0, 1]).is_err());
}
