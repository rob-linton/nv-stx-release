//! CT-PF-01 (manifest page body and record locator), CT-PF-04 (their negatives) and the unit half of CT-PF-14
//! (ownership through the manifest digest chain and the locator) for SEAM-04 §3.13 and §3.14. Golden fixtures under
//! `schemas/formats/fixtures/pf/{manifest-page,record-locator}/v1/` come from the independent reference
//! `tools/fixture-ref/pf_manifest.py` (F24, Python CRC32C and hashlib SHA-256).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_format::FormatError;
use nv_stx_format::locator::*;
use nv_stx_format::manifest::*;
use nv_stx_format::record::DecodeOptions;
use nv_stx_format::segment::{SegmentHeaderV1, decode_segment_header};
use std::path::PathBuf;

fn sha256(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    d.as_ref().try_into().unwrap()
}

struct Fx {
    name: String,
    meta: Vec<(String, String)>,
    bytes: Vec<u8>,
}

impl Fx {
    fn meta(&self, k: &str) -> Option<&str> {
        self.meta
            .iter()
            .find(|(mk, _)| mk == k)
            .map(|(_, v)| v.as_str())
    }
    fn expect(&self) -> &str {
        self.meta("expect").unwrap()
    }
    fn stage(&self) -> &str {
        self.meta("stage").unwrap_or("decode")
    }
    fn policy(&self) -> AuthTagPolicy {
        match self.meta("policy") {
            Some("required") => AuthTagPolicy::Required,
            None | Some("absent") => AuthTagPolicy::Absent,
            Some(p) => panic!("{}: policy {p}", self.name),
        }
    }
}

fn load(dir: &str, count: usize) -> Vec<Fx> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/formats/fixtures/pf")
        .join(dir);
    let mut out: Vec<Fx> = std::fs::read_dir(&d)
        .unwrap_or_else(|e| panic!("{}: {e}", d.display()))
        .map(|e| {
            let p = e.unwrap().path();
            let text = std::fs::read_to_string(&p).unwrap();
            let mut meta = Vec::new();
            let mut bytes = Vec::new();
            for line in text.lines() {
                if let Some(m) = line.strip_prefix("# ") {
                    if let Some((k, v)) = m.split_once(": ") {
                        meta.push((k.into(), v.into()));
                    }
                } else {
                    let data = line.split('#').next().unwrap();
                    bytes.extend(
                        data.split_whitespace()
                            .map(|t| u8::from_str_radix(t, 16).unwrap()),
                    );
                }
            }
            Fx {
                name: p.file_name().unwrap().to_string_lossy().into(),
                meta,
                bytes,
            }
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(out.len(), count, "{dir}: fixture set changed or missing");
    out
}

const PAGES: usize = 72;
const LOCATORS: usize = 16;

fn pages() -> Vec<Fx> {
    load("manifest-page/v1", PAGES)
}
fn page_bytes(name: &str) -> Vec<u8> {
    pages().into_iter().find(|f| f.name == name).unwrap().bytes
}
fn seg() -> SegmentHeaderV1 {
    let f = load("segment-header/v1", 33)
        .into_iter()
        .find(|f| f.name == "small-ingest.hex")
        .unwrap();
    decode_segment_header(&f.bytes, DecodeOptions::default()).unwrap()
}

fn tally(r: Result<(), FormatError>, f: &Fx, pos: &mut usize, neg: &mut usize) {
    match f.expect() {
        "ok" => {
            r.unwrap_or_else(|e| panic!("{}: {e}", f.name));
            *pos += 1;
        }
        code => {
            assert_eq!(r.err().map(|e| e.code()), Some(code), "{}", f.name);
            *neg += 1;
        }
    }
}

#[test]
fn ct_pf_01_04_manifest_pages_decode_reencode_and_reject() {
    let (mut pos, mut neg) = (0, 0);
    for f in pages().iter().filter(|f| f.stage() == "decode") {
        let r = decode_manifest_page(&f.bytes, f.policy()).map(|p| {
            // the encoder reproduces the independent reference byte for byte
            assert_eq!(
                encode_manifest_page(&p, f.policy()).unwrap(),
                f.bytes,
                "{}",
                f.name
            );
        });
        tally(r, f, &mut pos, &mut neg);
    }
    assert_eq!((pos, neg), (12, 49));
    let max = decode_manifest_page(&page_bytes("max-entries.hex"), AuthTagPolicy::Absent).unwrap();
    assert_eq!(page_bytes("max-entries.hex").len(), 32_708);
    assert!(matches!(max.entries, Entries::Leaf(ref v) if v.len() == MAX_PAGE_ENTRIES));
}

#[test]
fn ct_pf_14_digest_chain_children_and_parts() {
    let all = pages();
    let by = |n: &str| all.iter().find(|f| f.name == n).unwrap();
    let (mut pos, mut neg) = (0, 0);
    for f in all.iter().filter(|f| f.stage() != "decode") {
        // every chain fixture is a well-formed page on its own: the failure, if any, is the chain check
        decode_manifest_page(&f.bytes, f.policy()).unwrap_or_else(|e| panic!("{}: {e}", f.name));
        let parent =
            decode_manifest_page(&by(f.meta("parent").unwrap()).bytes, f.policy()).unwrap();
        let i: usize = f.meta("index").unwrap().parse().unwrap();
        let r = match f.stage() {
            "child" => verify_child(&parent, i, &f.bytes, f.policy(), &sha256).map(|_| ()),
            "part" => verify_part(&parent, i, &f.bytes, f.policy(), &sha256).map(|_| ()),
            s => panic!("{}: stage {s}", f.name),
        };
        tally(r, f, &mut pos, &mut neg);
    }
    assert_eq!((pos, neg), (4, 7));
    // the descended pages carry the translated ranges the reader needs
    let root = decode_manifest_page(&by("tree-root.hex").bytes, AuthTagPolicy::Absent).unwrap();
    let c = verify_child(
        &root,
        1,
        &by("tree-leaf-2.hex").bytes,
        AuthTagPolicy::Absent,
        &sha256,
    )
    .unwrap();
    assert_eq!((c.page_number, c.logical_start), (2, 1 << 20));
    // a leaf page has no children, so a chain can never loop back up
    assert_eq!(
        verify_child(
            &c,
            0,
            &by("tree-leaf-1.hex").bytes,
            AuthTagPolicy::Absent,
            &sha256
        )
        .unwrap_err()
        .code(),
        "PF_TORN_RECORD"
    );
}

#[test]
fn ct_pf_14_root_anchored_in_metadata_digest() {
    let b = page_bytes("leaf-root.hex");
    let d = sha256(&b);
    let p = verify_root(&b, &d, AuthTagPolicy::Absent, &sha256).unwrap();
    assert_eq!(p.object_logical_length, 1_548_576);
    let mut wrong = d;
    wrong[0] ^= 1;
    assert_eq!(
        verify_root(&b, &wrong, AuthTagPolicy::Absent, &sha256)
            .unwrap_err()
            .code(),
        "PF_CHECKSUM_MISMATCH"
    );
    // a non-root page offered as the root fails even with its own (correct) digest; both are verified, so the
    // disagreement is unsupported, never torn (SEAM-04 0.3 §3.13); the same page with its CRC broken stays a checksum
    // failure (the torn half)
    let leaf1 = page_bytes("tree-leaf-1.hex");
    assert_eq!(
        verify_root(&leaf1, &sha256(&leaf1), AuthTagPolicy::Absent, &sha256)
            .unwrap_err()
            .code(),
        "PF_FORMAT_UNSUPPORTED"
    );
    let mut torn = leaf1.clone();
    *torn.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify_root(&torn, &sha256(&torn), AuthTagPolicy::Absent, &sha256)
            .unwrap_err()
            .code(),
        "PF_CHECKSUM_MISMATCH"
    );
}

/// SEAM-04 0.3, the two manifest rules no decoded fixture can reach (the mutation run found them): decode derives
/// the entry form from `page_level` and ASSEMBLY, and a decoded parent always tiles with end > start. Both are still
/// enforced, as unsupported: a writer cannot encode a mismatched form, and `verify_part` refuses an inverted part range
/// in a parent it did not validate itself. Each is paired with the valid case.
#[test]
fn encoder_entry_form_and_inverted_part_range_are_unsupported() {
    // PRESERVE: a valid leaf root re-encodes; DENY: the same leaf entries claimed at level 1 cannot be written
    let b = page_bytes("leaf-root.hex");
    let p = decode_manifest_page(&b, AuthTagPolicy::Absent).unwrap();
    assert_eq!(encode_manifest_page(&p, AuthTagPolicy::Absent).unwrap(), b);
    let mut wrong = p.clone();
    wrong.page_level = 1;
    assert_eq!(
        encode_manifest_page(&wrong, AuthTagPolicy::Absent)
            .unwrap_err()
            .code(),
        "PF_FORMAT_UNSUPPORTED"
    );
    // PRESERVE: the decoded assembly verifies its part; DENY: the same part under an entry whose range is inverted
    let asm =
        decode_manifest_page(&page_bytes("assembly-root.hex"), AuthTagPolicy::Absent).unwrap();
    let part = page_bytes("part-1-root.hex");
    verify_part(&asm, 0, &part, AuthTagPolicy::Absent, &sha256).unwrap();
    let mut inverted = asm.clone();
    if let Entries::Part(ref mut es) = inverted.entries {
        let e = &mut es[0];
        std::mem::swap(&mut e.logical_start, &mut e.logical_end);
    } else {
        panic!("assembly-root.hex holds part entries");
    }
    assert_eq!(
        verify_part(&inverted, 0, &part, AuthTagPolicy::Absent, &sha256)
            .unwrap_err()
            .code(),
        "PF_FORMAT_UNSUPPORTED"
    );
}

#[test]
fn auth_tag_policy_both_halves() {
    let tagged = page_bytes("tagged-root.hex");
    let plain = page_bytes("leaf-root.hex");
    let p = decode_manifest_page(&tagged, AuthTagPolicy::Required).unwrap();
    assert_eq!(p.auth_tag.as_deref(), Some(&[0xA5u8; 16][..]));
    decode_manifest_page(&plain, AuthTagPolicy::Absent).unwrap();
    for (b, policy) in [
        (&tagged, AuthTagPolicy::Absent),
        (&plain, AuthTagPolicy::Required),
    ] {
        assert_eq!(
            decode_manifest_page(b, policy).unwrap_err().code(),
            "PF_FORMAT_UNSUPPORTED"
        );
    }
}

#[test]
fn every_single_byte_flip_and_truncation_is_rejected() {
    for name in ["leaf-root.hex", "tree-root.hex", "assembly-root.hex"] {
        let b = page_bytes(name);
        assert!(decode_manifest_page(&b, AuthTagPolicy::Absent).is_ok());
        for i in 0..b.len() {
            let mut x = b.clone();
            x[i] ^= 1;
            assert!(
                decode_manifest_page(&x, AuthTagPolicy::Absent).is_err(),
                "{name}: flip {i}"
            );
        }
        for n in 0..b.len() {
            assert!(
                decode_manifest_page(&b[..n], AuthTagPolicy::Absent).is_err(),
                "{name}: truncation {n}"
            );
        }
    }
    let l = load("record-locator/v1", LOCATORS)
        .into_iter()
        .find(|f| f.name == "segment-copy.hex")
        .unwrap()
        .bytes;
    assert!(decode_locator(&l).is_ok());
    for i in 0..l.len() {
        let mut x = l.clone();
        x[i] ^= 1;
        assert!(decode_locator(&x).is_err(), "locator flip {i}");
    }
    for n in 0..l.len() {
        assert!(decode_locator(&l[..n]).is_err(), "locator truncation {n}");
    }
}

#[test]
fn ct_pf_01_04_14_record_locators() {
    let h = seg();
    let (mut pos, mut neg) = (0, 0);
    for f in load("record-locator/v1", LOCATORS) {
        let r = decode_locator(&f.bytes).and_then(|l| {
            if f.stage() == "segment" {
                l.check_segment(&h)?;
            }
            if f.expect() == "ok" {
                assert_eq!(encode_locator(&l).unwrap().to_vec(), f.bytes, "{}", f.name);
            }
            Ok(())
        });
        tally(r, &f, &mut pos, &mut neg);
    }
    assert_eq!((pos, neg), (1, 15));
    let l = decode_locator(
        &load("record-locator/v1", LOCATORS)
            .into_iter()
            .find(|f| f.name == "segment-copy.hex")
            .unwrap()
            .bytes,
    )
    .unwrap();
    l.check_prefix_crc(0x1111_1111).unwrap();
    assert_eq!(
        l.check_prefix_crc(0x1111_1112).unwrap_err().code(),
        "PF_CHECKSUM_MISMATCH"
    );
}
