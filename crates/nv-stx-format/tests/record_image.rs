//! S4.18 T2-1e: `record_image_v1` (the SEAM-04 owner's ruling (b) of 17 November 2026), checked against an oracle that
//! is not the encoder: the golden record prefix (`schemas/formats/fixtures/pf/record-prefix/v1/raw-data-chunk.hex`, laid
//! out by the independent reference `tools/fixture-ref/pf.py`) with the §3.8 table's byte ranges of the physical fields
//! and of `prefix_crc32c` zeroed by hand, then the payload.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_format::record::*;
use std::path::PathBuf;

struct V1Codes;

impl ReprRegistry for V1Codes {
    fn accepts(&self, field: ReprField, code: u16, version: u16) -> bool {
        version == 1
            && match field {
                ReprField::Compression => code == 0x0101,
                ReprField::Encryption => code == 0x0201,
                ReprField::Chunking => code == 0x0301,
            }
    }
}

/// The golden prefix's bytes and its `payload` line.
fn golden() -> (Vec<u8>, Vec<u8>) {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/formats/fixtures/pf/record-prefix/v1/raw-data-chunk.hex");
    let text = std::fs::read_to_string(&p).unwrap();
    let (mut bytes, mut payload) = (Vec::new(), Vec::new());
    for line in text.lines() {
        if let Some(m) = line.strip_prefix("# ") {
            if let Some(hex) = m.strip_prefix("payload: ") {
                payload = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                    .collect();
            }
        } else {
            let data = line.split('#').next().unwrap();
            bytes.extend(
                data.split_whitespace()
                    .map(|t| u8::from_str_radix(t, 16).unwrap()),
            );
        }
    }
    (bytes, payload)
}

#[test]
fn the_image_is_the_stored_header_with_its_physical_fields_zero_then_the_payload() {
    let (prefix, payload) = golden();
    assert_eq!(payload.len(), 8);
    let d = decode_record_prefix(&prefix, &V1Codes, DecodeOptions::default()).unwrap();
    // the oracle: §3.8 byte ranges, zeroed in the reference's own bytes
    let total = u32::from_le_bytes(prefix[12..16].try_into().unwrap()) as usize;
    let mut want = prefix[..total].to_vec();
    for (from, to) in [
        (96, 112),  // allocation_id
        (112, 120), // allocation_generation
        (120, 128), // segment_generation
        (160, 168), // record_sequence
        (168, 184), // staging_lease_id
        (184, 188), // prefix_crc32c
    ] {
        want[from..to].fill(0);
    }
    want.extend_from_slice(&payload);
    let image = record_image_v1(&d.header, &payload).unwrap();
    assert_eq!(image, want);
    // ALLOW: a relocated copy (new allocation, segment, sequence and lease) has the same image
    let mut moved = d.header.clone();
    moved.allocation_id = [0x77; 16];
    moved.allocation_generation = 9;
    moved.segment_generation = 4;
    moved.record_sequence = 1234;
    moved.staging_lease_id = [0x55; 16];
    assert_eq!(record_image_v1(&moved, &payload).unwrap(), image);
    // DENY: another record ID, another length field or another payload byte is another image
    let mut other = d.header.clone();
    other.record_id[0] ^= 1;
    assert_ne!(record_image_v1(&other, &payload).unwrap(), image);
    let mut flipped = payload.clone();
    flipped[3] ^= 0x80;
    assert_ne!(record_image_v1(&d.header, &flipped).unwrap(), image);
    // a payload that is not stored_length long is refused, never padded or cut
    assert!(record_image_v1(&d.header, &payload[..7]).is_err());
    assert!(record_image_v1(&d.header, &[payload.clone(), vec![0]].concat()).is_err());
}
