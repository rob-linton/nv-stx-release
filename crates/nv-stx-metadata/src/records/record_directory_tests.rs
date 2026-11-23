//! S4.18 T4-3f-2a item 3 (SEAM-03 §3.6.3, the SEAM-24 owner's rulings Q-S24-2 and Q-S03-1 with nv-stx2's conditions):
//! a backup snapshot's RecordDirectory `0x22` body decodes only as a snapshot body, the stored-row decode keeps refusing
//! it, and the fill a restore stages passes R11 with coverage always none (CT-BAK-20, CT-MD-04).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::families::validate_key;
use crate::key::KeyBuf;
use crate::records::publication::{decode_body, encode_body};
use crate::value::{ValueHeader, ValueProtection, encode_value};

const T: [u8; 16] = [0x01; 16];
const N: [u8; 16] = [0x0A; 16];
const RID: [u8; 16] = [0x52; 16];

fn tag(code: u32) -> Option<ReprTag> {
    Some(ReprTag { code, version: 1 })
}

fn placement(node: u8) -> Placement {
    Placement {
        node_id: vec![node; 16],
        pool_id: vec![0x50; 16],
        locator: vec![0x4C; LOCATOR_LEN],
        placement_generation: 7,
        allocation_generation: 3,
        flush_profile: 1,
        qualification: 1,
        writer_epoch: 2,
    }
}

fn live() -> RecordDirectoryEntry {
    RecordDirectoryEntry {
        record_id: RID.to_vec(),
        security_domain: vec![0x53; 16],
        representation: Some(RecordRepresentation {
            compression: tag(0x0101),
            encryption: tag(0x0201),
            chunking: tag(0x0301),
            representation_version: 1,
            checksum_code: 1,
        }),
        logical_length: 4096,
        stored_length: 4096,
        placements: vec![placement(0x4E)],
        protection_state: ProtectionState::Protected as i32,
        live_generation: 2,
        retiring_since_ts: None,
        pin_count_hint: 0,
        key_ref: vec![],
        fingerprint: vec![],
        stripe: None,
        protection_receipt_generation: 9,
        payload_crc32c: 0x1EDC_6F41,
        coverage: None,
    }
}

/// The source row with a floor-4 coverage (field 16), as a protocol-4 source writes it.
fn covered() -> RecordDirectoryEntry {
    RecordDirectoryEntry {
        placements: vec![placement(0x4E), placement(0x4F)],
        coverage: Some(ProtectionCoverage {
            below_policy: false,
            distinct_servers: 2,
            tolerated_servers: 1,
            level: CoverageLevel::Server as i32,
        }),
        ..live()
    }
}

#[test]
fn ct_bak_20_t43f2_decode_snapshot_allow_empty_placements() {
    let body = live().snapshot_body();
    let e = RecordDirectoryEntry::decode_snapshot(&RID, &body).unwrap();
    assert!(e.placements.is_empty() && e.stripe.is_none());
    assert_eq!(e.stored_length, 4096);
    // a floor-4 source row's coverage rides the snapshot body (it names the source's placements)
    let c = RecordDirectoryEntry::decode_snapshot(&RID, &covered().snapshot_body()).unwrap();
    assert!(c.coverage.is_some());
}

#[test]
fn ct_md_04_t43f2_deny_stored_decode_of_a_snapshot_body() {
    // SEAM-03 INV-MD-38: the stored-row decode keeps R11: a snapshot body is never a storable value
    let body = live().snapshot_body();
    assert!(decode_body::<RecordDirectoryEntry>(&body).is_err());
}

#[test]
fn ct_md_04_t43f2_deny_decode_snapshot_with_placements_stripe_or_other_record() {
    use prost::Message as _;
    // placements present
    let with_placements = live().encode_to_vec();
    assert!(RecordDirectoryEntry::decode_snapshot(&RID, &with_placements).is_err());
    // a stripe (never backed up)
    let striped = RecordDirectoryEntry {
        placements: Vec::new(),
        stripe: Some(StripeRef {
            stripe_id: vec![0x5E; 16],
            member_index: 0,
        }),
        ..live()
    }
    .encode_to_vec();
    assert!(RecordDirectoryEntry::decode_snapshot(&RID, &striped).is_err());
    // another record than the key's
    assert!(RecordDirectoryEntry::decode_snapshot(&[0x99; 16], &live().snapshot_body()).is_err());
    // a rule other than R11 still holds (stored_length 0)
    let empty = RecordDirectoryEntry {
        stored_length: 0,
        ..live()
    }
    .snapshot_body();
    assert!(RecordDirectoryEntry::decode_snapshot(&RID, &empty).is_err());
}

#[test]
fn ct_bak_20_t43f2_fill_passes_r11_with_coverage_none() {
    for source in [live(), covered()] {
        let snap = RecordDirectoryEntry::decode_snapshot(&RID, &source.snapshot_body()).unwrap();
        let filled = snap.fill(vec![placement(0x61), placement(0x62)]).unwrap();
        // SEAM-03 INV-MD-38: (Q-S24-2) coverage none at every floor; placements from the receipts at generation 1
        assert_eq!(filled.coverage, None);
        assert_eq!(filled.stripe, None);
        assert_eq!(filled.placements.len(), 2);
        assert!(
            filled
                .placements
                .iter()
                .all(|p| p.placement_generation == 1)
        );
        // every other field kept
        assert_eq!(
            (
                filled.protection_state,
                filled.live_generation,
                filled.retiring_since_ts,
                filled.key_ref.clone(),
                filled.protection_receipt_generation,
                filled.payload_crc32c,
                filled.stored_length,
            ),
            (
                source.protection_state,
                source.live_generation,
                source.retiring_since_ts,
                source.key_ref.clone(),
                source.protection_receipt_generation,
                source.payload_crc32c,
                source.stored_length,
            )
        );
        // the stored-row codec takes it (R11 passes)
        let bytes = encode_body(&filled).unwrap();
        assert_eq!(decode_body::<RecordDirectoryEntry>(&bytes).unwrap(), filled);
    }
    // DENY: a fill with no placement or more than 8 breaks R11
    let snap = RecordDirectoryEntry::decode_snapshot(&RID, &live().snapshot_body()).unwrap();
    assert!(snap.fill(Vec::new()).is_err());
    assert!(
        snap.fill((0..9).map(|i| placement(0x60 + i)).collect())
            .is_err()
    );
}

fn value(owner_ns: &[u8; 16], body: &[u8], key: &[u8]) -> Vec<u8> {
    let (kh, _) = validate_key(key).unwrap();
    let h = ValueHeader {
        domain: crate::key::DomainClass::Namespace,
        family: 0x22,
        protection: ValueProtection::None,
        schema_id: RECORD_DIRECTORY_SCHEMA_ID,
        schema_version: RECORD_DIRECTORY_SCHEMA_VERSION,
        flags: 0,
        owner_tenant: T,
        owner_namespace: *owner_ns,
        record_revision: 4,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    encode_value(&kh, &h, body).unwrap()
}

#[test]
fn ct_bak_20_t43f2_snapshot_records_top_level_and_grouped() {
    let body = live().snapshot_body();
    // top level: 0x22 ‖ record_id
    let top = {
        let mut k = KeyBuf::namespace(&T, &N, 0x22).unwrap();
        k.id(&RID).unwrap();
        k.finish().unwrap()
    };
    // grouped: 0xE7 ‖ bucket ‖ esc(key) ‖ 0x22 ‖ record_id
    let rid2 = [0x53; 16];
    let grouped = {
        let mut k = KeyBuf::object_group(&T, &N, &[0x0B; 16], b"obj", 0x22).unwrap();
        k.id(&rid2).unwrap();
        k.finish().unwrap()
    };
    let body2 = RecordDirectoryEntry {
        record_id: rid2.to_vec(),
        ..live()
    }
    .snapshot_body();
    let v_top = value(&N, &body, &top);
    let v_grouped = value(&N, &body2, &grouped);
    let bucket = {
        let mut k = KeyBuf::namespace(&T, &N, 0x03).unwrap();
        k.id(&[0x0B; 16]).unwrap();
        k.finish().unwrap()
    };
    // a row of another family is skipped (its value is never decoded here)
    let rows: Vec<(u8, &[u8], &[u8])> = vec![
        (0x22, &top[35..], &v_top),
        (0x03, &bucket[35..], b"not a value"),
        (0xE7, &grouped[35..], &v_grouped),
    ];
    let found = snapshot_records(&T, &N, &rows).unwrap();
    assert_eq!(found.len(), 2);
    assert_eq!((found[0].index, found[0].record_id), (0, RID));
    assert_eq!((found[1].index, found[1].record_id), (2, rid2));
    assert_eq!(found[1].header.record_revision, 4);
    // DENY: another owner's stamp, and a body naming another record
    // the foreign value as its owner's own key stores it (the codec writes no foreign stamp; same tuple shape)
    let foreign_key = {
        let mut k = KeyBuf::namespace(&T, &[0x0C; 16], 0x22).unwrap();
        k.id(&RID).unwrap();
        k.finish().unwrap()
    };
    let foreign = value(&[0x0C; 16], &body, &foreign_key);
    assert!(snapshot_records(&T, &N, &[(0x22, &top[35..], &foreign)]).is_err());
    let mismatch = value(&N, &body2, &top);
    assert!(snapshot_records(&T, &N, &[(0x22, &top[35..], &mismatch)]).is_err());
}
