//! CT-DM-31 (SEAM-02 0.11): the representation registry. `schemas/records/dm/representation-codes.v1.json` is checked
//! against the §3.11 table parsed from the seam document (an oracle the JSON is not derived from in code), the crate's
//! admitted sets (INV-DM-43) against the JSON's `selectable` flags, and the `lz4` versions and frame descriptors
//! against the LZ4 frame-format bit layout written out here by hand.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_types::id::{PackageId, ReleaseId};
use nv_stx_types::repr::{LZ4_BLOCK, LZ4_FRAME, LZ4_FRAME_CHECKSUMS};
use nv_stx_types::{ArtifactDigest, CodecSelection, DomainError, ProviderRef, ReprTag};
use serde_json::Value;

const SEAM02: &str = include_str!("../../../PLANS/architecture/seams/SEAM-02-domain-model.md");
const REGISTRY: &str = include_str!("../../../schemas/records/dm/representation-codes.v1.json");

fn hex(s: &str) -> u16 {
    u16::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

/// The rows the XO number register's grant of 22 November 2026 (S4.9 slice 1) made of the reserved `0x05xx, 0x06xx`
/// row: protection schemes 0x0500-0x05FF, `nvstx-cp009-fp-v1` 0x0601, fingerprint algorithms 0x0602-0x06FF (0x0600
/// unused). The daily docs PR writes them into §3.11; until it does, a combined `xx` row in the document stands for
/// exactly these (an order-free carve-out: either document state must equal the registry).
const GRANTED_05_06: [(u16, u16); 3] = [(0x0500, 0x05FF), (0x0601, 0x0601), (0x0602, 0x06FF)];

/// `(from, to)` of every §3.11 table row, the `0x0204-0x027F / 0x0280-0x02FF` row split in two and `0x05xx, 0x06xx`
/// read as [`GRANTED_05_06`].
fn table_ranges() -> Vec<(u16, u16)> {
    let start = SEAM02.find("### 3.11 ").unwrap();
    let end = start + SEAM02[start..].find("### 3.12 ").unwrap();
    let mut out = vec![];
    for line in SEAM02[start..end].lines() {
        let c: Vec<&str> = line.split('|').map(str::trim).collect();
        if c.len() < 6 || !c[1].starts_with("0x0") {
            continue;
        }
        if c[1].contains("xx") {
            out.extend(GRANTED_05_06);
            continue;
        }
        for part in c[1].split(" / ") {
            let (a, b) = part.split_once('-').unwrap_or((part, part));
            out.push((hex(a), hex(b)));
        }
    }
    out
}

fn registry() -> Vec<Value> {
    let v: Value = serde_json::from_str(REGISTRY).unwrap();
    assert_eq!(v["x-nv-stx-seam"], "SEAM-02");
    v["codes"].as_array().unwrap().clone()
}

#[test]
fn ct_dm_31_registry_equals_the_section_3_11_table() {
    let doc = table_ranges();
    let json: Vec<(u16, u16)> = registry()
        .iter()
        .map(|r| {
            (
                hex(r["from"].as_str().unwrap()),
                hex(r["to"].as_str().unwrap()),
            )
        })
        .collect();
    assert_eq!(json, doc, "registry rows must equal §3.11, in order");
    // append-only shape: sorted, non-overlapping
    for w in json.windows(2) {
        assert!(w[0].1 < w[1].0, "{:#06x} overlaps {:#06x}", w[0].1, w[1].0);
    }
}

#[test]
fn ct_dm_31_admitted_sets_agree_with_the_registry() {
    for r in registry() {
        let (from, to) = (
            hex(r["from"].as_str().unwrap()),
            hex(r["to"].as_str().unwrap()),
        );
        let selectable = r["selectable"].as_str();
        let versions: Vec<u16> = r["versions"]
            .as_array()
            .map(|a| a.iter().map(|v| v.as_u64().unwrap() as u16).collect())
            .unwrap_or_else(|| vec![1]);
        for code in [from, to] {
            for &version in &versions {
                let t = ReprTag { code, version };
                assert_eq!(
                    t.is_selectable_codec(),
                    selectable == Some("codec"),
                    "{code:#06x} v{version}"
                );
                assert_eq!(
                    t.is_selectable_chunking(),
                    selectable == Some("chunking"),
                    "{code:#06x}"
                );
                assert_eq!(
                    t.is_payload_suite(),
                    selectable == Some("payload_suite"),
                    "{code:#06x}"
                );
            }
        }
    }
}

fn provider() -> ProviderRef {
    ProviderRef {
        package: PackageId::from_bytes([0x44; 16]).unwrap(),
        release: ReleaseId::from_bytes([0x55; 16]).unwrap(),
        release_digest: ArtifactDigest::from_cbe([0x66; 32]),
    }
}

#[test]
fn ct_dm_31_lz4_versions() {
    // PRESERVE: the three §3.11 forms, the same numbers the registry lists
    let lz4 = registry().into_iter().find(|r| r["name"] == "lz4").unwrap();
    assert_eq!(lz4["versions"], serde_json::json!([1, 2, 3]));
    assert_eq!((LZ4_BLOCK, LZ4_FRAME, LZ4_FRAME_CHECKSUMS), (1, 2, 3));
    for v in [1u16, 2, 3] {
        assert!(
            CodecSelection::new(
                provider(),
                ReprTag {
                    code: 0x0102,
                    version: v
                }
            )
            .is_ok()
        );
    }
    // DENY: any other version is unknown, never a guessed form
    for v in [0u16, 4, 0xFFFF] {
        assert_eq!(
            CodecSelection::new(
                provider(),
                ReprTag {
                    code: 0x0102,
                    version: v
                }
            ),
            Err(DomainError::UnknownRepresentation { code: 0x0102 }),
            "lz4 v{v}"
        );
    }
}

#[test]
fn ct_dm_31_lz4_frame_descriptors_follow_the_frame_format() {
    // LZ4 frame format, FLG: bits 7-6 version (01), 5 B.Indep, 4 B.Checksum, 3 C.Size, 2 C.Checksum, 1 reserved,
    // 0 DictID. BD: bits 6-4 block maximum size, 4 = 64 KiB.
    let version_01 = 0b0100_0000u8;
    let (b_indep, b_checksum, c_size, c_checksum) = (1u8 << 5, 1u8 << 4, 1u8 << 3, 1u8 << 2);
    let flg_v2 = version_01 | b_indep | c_size;
    let flg_v3 = flg_v2 | b_checksum | c_checksum;
    let bd_64k = 4u8 << 4;
    assert_eq!((flg_v2, flg_v3, bd_64k), (0x68, 0x7C, 0x40));
    // the registry and the §3.11 row state the same descriptors
    let lz4 = registry().into_iter().find(|r| r["name"] == "lz4").unwrap();
    let forms = &lz4["version_forms"];
    assert!(
        forms["2"].as_str().unwrap().contains("FLG 0x68")
            && forms["2"].as_str().unwrap().contains("BD 0x40")
    );
    assert!(
        forms["3"].as_str().unwrap().contains("FLG 0x7C")
            && forms["3"].as_str().unwrap().contains("BD 0x40")
    );
    let row = SEAM02
        .lines()
        .find(|l| l.starts_with("| 0x0102 | compression | `lz4`"))
        .unwrap();
    assert!(row.contains("FLG `0x68`") && row.contains("FLG `0x7C`") && row.contains("BD `0x40`"));
}
