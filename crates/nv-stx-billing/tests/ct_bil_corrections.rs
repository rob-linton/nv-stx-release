//! S4.20 P2-5, SEAM-25 §3.12.3/§3.24 (CT-BIL-11 unit part): the `0x1B` UsageCorrection body (schema 0x1907) and its key
//! codec `namespace_id ‖ interval_start_ms ‖ correction_id` (ADMINISTRATIVE domain). A correction round-trips, names its
//! whole key (the closed interval it corrects, [ARCH]) and is refused `MD_VALUE_MALFORMED` when it breaks
//! `schemas/records/bil/usage-correction.v1.proto`'s rules.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use nv_stx_billing::records::{
    CORRECTION_SOURCE_RECONCILIATION, CURSOR_KIND_PARTITION, CURSOR_KIND_PRODUCER, MAX_VALUE_BYTES,
    USAGE_CORRECTION_SCHEMA_ID, UsageCorrection, UsageCorrectionKey, decode_usage_correction,
    encode_usage_correction,
};
use nv_stx_types::id::{NamespaceId, UsageCorrectionId};
use prost::Message as _;

const NS: [u8; 16] = [0x4A; 16];
const CID: [u8; 16] = [0xC1; 16];
const BUCKET: [u8; 16] = [0xB1; 16];
const ACTOR: [u8; 16] = [0xAC; 16];
const PRODUCER: [u8; 16] = [0x9D; 16];
const EPOCH: u64 = (1 << 32) | 0x1111;
/// An hour-aligned UTC time (2026-10-01T00:00Z).
const T0: u64 = 1_790_812_800_000;
const READS: u32 = 0x10; // requests.read, a counter meter
const STORAGE: u32 = 1; // storage.logical_retained, a level meter

/// A late checkpoint's correction of the READS series of `(BUCKET, ACTOR)` in the closed interval `T0`.
fn producer_correction() -> UsageCorrection {
    UsageCorrection {
        namespace_id: NS.to_vec(),
        interval_start_ms: T0,
        correction_id: CID.to_vec(),
        meter_ordinal: READS,
        bucket_id: BUCKET.to_vec(),
        principal_kind: 1,
        principal_id: ACTOR.to_vec(),
        quantity: "4".to_owned(),
        level_delta: 0,
        source_cursor_kind: CURSOR_KIND_PRODUCER,
        producer_id: PRODUCER.to_vec(),
        boot_epoch: EPOCH,
        seq: 1,
        partition: 0,
        development_interval: true,
        reconciliation_id: Vec::new(),
    }
}

/// A late lifecycle delta's correction of the anonymous STORAGE level series, from a partition batch.
fn partition_correction() -> UsageCorrection {
    UsageCorrection {
        bucket_id: BUCKET.to_vec(),
        meter_ordinal: STORAGE,
        principal_kind: 2,
        principal_id: Vec::new(),
        quantity: "-5900000".to_owned(),
        level_delta: -100,
        source_cursor_kind: CURSOR_KIND_PARTITION,
        producer_id: Vec::new(),
        boot_epoch: 0,
        seq: 9,
        partition: 1,
        development_interval: false,
        ..producer_correction()
    }
}

#[test]
fn ct_bil_11_the_schema_id_is_the_next_of_the_seam_25_range() {
    // SEAM-25 OD-BIL-12: after IntervalStatus 0x1905 and LevelCarry 0x1906
    assert_eq!(USAGE_CORRECTION_SCHEMA_ID, 0x1907);
}

#[test]
fn ct_bil_11_a_correction_round_trips_and_names_its_key() {
    for c in [producer_correction(), partition_correction()] {
        let bytes = encode_usage_correction(&c).unwrap();
        assert_eq!(decode_usage_correction(&bytes).unwrap(), c);
        let k = c.key().unwrap();
        assert_eq!(k.namespace.as_bytes(), &NS);
        assert_eq!(
            k.interval_start_ms, T0,
            "the link: the closed interval it corrects"
        );
        assert_eq!(k.correction_id.as_bytes(), &CID);
    }
    // field 1 is the namespace, field 2 the interval, field 3 the correction ID (the .proto's numbers)
    let wire = producer_correction().encode_to_vec();
    assert_eq!(&wire[..2], &[0x0A, 16]);
    assert_eq!(&wire[2..18], &NS);
    assert_eq!(wire[18], 0x10);
}

#[test]
fn ct_bil_11_the_key_codec_is_namespace_interval_correction() {
    let k = UsageCorrectionKey {
        namespace: NamespaceId::from_bytes(NS).unwrap(),
        interval_start_ms: T0,
        correction_id: UsageCorrectionId::from_bytes(CID).unwrap(),
    };
    let t = k.to_tuple();
    assert_eq!(&t[..16], &NS);
    assert_eq!(&t[16..24], &T0.to_be_bytes());
    assert_eq!(&t[24..], &CID);
    assert_eq!(UsageCorrectionKey::from_tuple(&t).unwrap(), k);
    // one interval's corrections are exactly the namespace ‖ interval prefix
    assert_eq!(
        UsageCorrectionKey::prefix(&k.namespace, T0).as_slice(),
        &t[..UsageCorrectionKey::PREFIX_LEN]
    );
    assert_eq!(producer_correction().key().unwrap(), k);
    // refusals: a short tuple, a zero namespace or correction ID, an interval past i64::MAX
    assert!(UsageCorrectionKey::from_tuple(&t[..39]).is_err());
    let mut z = t;
    z[..16].fill(0);
    assert!(UsageCorrectionKey::from_tuple(&z).is_err());
    let mut z = t;
    z[24..].fill(0);
    assert!(UsageCorrectionKey::from_tuple(&z).is_err());
    let mut z = t;
    z[16..24].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(UsageCorrectionKey::from_tuple(&z).is_err());
}

#[test]
fn ct_bil_11_every_broken_rule_is_refused_value_malformed() {
    type Edit = fn(&mut UsageCorrection);
    let cases: &[(&str, Edit)] = &[
        ("no namespace", |c| c.namespace_id.clear()),
        ("zero namespace", |c| c.namespace_id = vec![0; 16]),
        ("short correction id", |c| c.correction_id = vec![1; 15]),
        ("zero correction id", |c| c.correction_id = vec![0; 16]),
        ("interval past i64", |c| c.interval_start_ms = u64::MAX),
        ("meter outside the catalogue", |c| c.meter_ordinal = 0xFFFF),
        ("level on a counter", |c| c.level_delta = 3),
        ("non-canonical quantity", |c| c.quantity = "04".to_owned()),
        ("float quantity", |c| c.quantity = "4.0".to_owned()),
        ("a zero delta", |c| c.quantity = "0".to_owned()),
        ("bad principal", |c| c.principal_kind = 9),
        ("anonymous with an id", |c| c.principal_kind = 2),
        ("short bucket", |c| c.bucket_id = vec![1; 3]),
        ("unknown source", |c| c.source_cursor_kind = 3),
        ("producer without id", |c| c.producer_id.clear()),
        ("producer without epoch", |c| c.boot_epoch = 0),
        ("partition batch with producer", |c| {
            c.source_cursor_kind = CURSOR_KIND_PARTITION;
        }),
        ("no position", |c| c.seq = 0),
        ("partition past u16", |c| c.partition = 0x1_0000),
    ];
    for (why, edit) in cases {
        let mut c = producer_correction();
        edit(&mut c);
        let e = encode_usage_correction(&c).unwrap_err();
        assert_eq!(e.code(), "MD_VALUE_MALFORMED", "{why}");
        let e = decode_usage_correction(&c.encode_to_vec()).unwrap_err();
        assert_eq!(e.code(), "MD_VALUE_MALFORMED", "{why}");
    }
    // garbage and oversize bytes
    assert!(decode_usage_correction(&[0xFF, 0xFF]).is_err());
    assert!(decode_usage_correction(&vec![0; MAX_VALUE_BYTES + 1]).is_err());
}

/// (S4.20 P4b2, SEAM-25 §3.13 "Resolution", INV-BIL-12) An accepted reconciliation's correction: source kind 4, its
/// document's ReconciliationId, no producer, epoch or partition, its proposal's 1-based index as `seq`. ALLOW: it
/// round-trips. DENY: a reconciliation ID on an intake correction, none on a reconciliation's, and evidence position
/// fields on one.
#[test]
fn s420p4b2_a_reconciliation_correction_names_its_document() {
    let rc = UsageCorrection {
        source_cursor_kind: CORRECTION_SOURCE_RECONCILIATION,
        producer_id: Vec::new(),
        boot_epoch: 0,
        partition: 0,
        seq: 1,
        reconciliation_id: vec![0x9A; 16],
        ..partition_correction()
    };
    let bytes = encode_usage_correction(&rc).unwrap();
    assert_eq!(decode_usage_correction(&bytes).unwrap(), rc);
    let refused = |c: UsageCorrection, what: &str| {
        assert_eq!(
            encode_usage_correction(&c).expect_err(what).code(),
            "MD_VALUE_MALFORMED",
            "{what}"
        );
    };
    refused(
        UsageCorrection {
            reconciliation_id: Vec::new(),
            ..rc.clone()
        },
        "no reconciliation ID",
    );
    refused(
        UsageCorrection {
            reconciliation_id: vec![0; 16],
            ..rc.clone()
        },
        "a zero reconciliation ID",
    );
    refused(
        UsageCorrection {
            producer_id: PRODUCER.to_vec(),
            ..rc.clone()
        },
        "a producer on a reconciliation's correction",
    );
    refused(
        UsageCorrection {
            partition: 3,
            ..rc.clone()
        },
        "a partition on a reconciliation's correction",
    );
    refused(
        UsageCorrection {
            reconciliation_id: vec![0x9A; 16],
            ..partition_correction()
        },
        "a reconciliation ID on an intake correction",
    );
}
