//! CT-PF-01 (pool and allocation descriptors, segment header, seal index and seal block), CT-PF-04 (their negative
//! cases) and the unit half of CT-PF-14 (ownership) for SEAM-04 §3.5-§3.7. Golden fixtures under
//! `schemas/formats/fixtures/pf/` are laid out from the seam tables by the independent reference
//! `tools/fixture-ref/pf_structures.py` (F24, Python CRC32C and hashlib SHA-256); the Rust codecs must accept and
//! reproduce the valid ones byte for byte and reject each negative with its expected code.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_format::desc::*;
use nv_stx_format::record::DecodeOptions;
use nv_stx_format::segment::*;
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
        self.meta("expect")
            .unwrap_or_else(|| panic!("{}: no expect", self.name))
    }
    fn stage(&self) -> &str {
        self.meta("stage").unwrap_or("decode")
    }
}

/// Loads every fixture of `dir` and asserts the exact count, so a missing or emptied directory fails.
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

fn one(dir: &str, count: usize, name: &str) -> Vec<u8> {
    load(dir, count)
        .into_iter()
        .find(|f| f.name == name)
        .unwrap()
        .bytes
}

const POOLS: usize = 27;
const ALLOCS: usize = 9;
const SEGS: usize = 33;
const INDEXES: usize = 12;
const BLOCKS: usize = 18;

fn opts() -> DecodeOptions {
    DecodeOptions::default()
}
fn pool() -> PoolDescriptorV1 {
    decode_pool_descriptor(&one("pool-desc/v1", POOLS, "dev-pool.hex"), opts()).unwrap()
}
fn alloc() -> AllocationDescriptorV1 {
    decode_allocation_descriptor(&one("alloc-desc/v1", ALLOCS, "active.hex"), opts()).unwrap()
}
fn seg() -> SegmentHeaderV1 {
    decode_segment_header(&one("segment-header/v1", SEGS, "small-ingest.hex"), opts()).unwrap()
}
fn index() -> SealIndexV1 {
    decode_seal_index(&one("seal-index/v1", INDEXES, "two-records.hex"), &sha256).unwrap()
}
fn block() -> SealBlockV1 {
    decode_seal_block(&one("seal-block/v1", BLOCKS, "sealed.hex")).unwrap()
}

/// Runs one fixture directory: each valid fixture decodes (and re-encodes byte for byte where `reencode` is given),
/// each negative is rejected with its code at its stage. Returns (positives, negatives).
type Reencode<'a, T> = Option<&'a dyn Fn(&T) -> Vec<u8>>;
type Mutation<T> = (&'static str, fn(&mut T));
type Case<T> = (&'static str, fn(&mut T), &'static str);

fn run<T>(
    dir: &str,
    count: usize,
    decode: impl Fn(&[u8]) -> Result<T, nv_stx_format::FormatError>,
    reencode: Reencode<'_, T>,
    later: impl Fn(&Fx, &T) -> Result<(), nv_stx_format::FormatError>,
) -> (usize, usize) {
    let (mut pos, mut neg) = (0, 0);
    for f in load(dir, count) {
        let got = decode(&f.bytes).and_then(|v| {
            if f.stage() != "decode" {
                later(&f, &v)?;
            }
            Ok(v)
        });
        match f.expect() {
            "ok" => {
                let v = got.unwrap_or_else(|e| panic!("{}: {e}", f.name));
                if let Some(enc) = reencode {
                    assert_eq!(enc(&v), f.bytes, "{}: re-encode differs", f.name);
                }
                pos += 1;
            }
            code => {
                assert_eq!(
                    got.err().map(|e| e.code()),
                    Some(code),
                    "{}: wrong outcome",
                    f.name
                );
                neg += 1;
            }
        }
    }
    (pos, neg)
}

#[test]
fn ct_pf_01_04_pool_descriptor() {
    let r = run(
        "pool-desc/v1",
        POOLS,
        |b| decode_pool_descriptor(b, opts()),
        Some(&|p| encode_pool_descriptor(p).unwrap()),
        |_, _| Ok(()),
    );
    // 3 valid images; 22 negatives. Every CRC-valid rule break is PF_FORMAT_UNSUPPORTED, each paired with its torn
    // copy (CRC broken: PF_CHECKSUM_MISMATCH) (SEAM-04 0.3)
    assert_eq!(r, (3, 24));
    let p = pool();
    assert_eq!(
        (p.media_class, p.qualification, p.flush_profile),
        (
            MediaClass::Nvme,
            Qualification::DevelopmentOnly,
            FlushProfile::XfsBufferedFdatasync
        )
    );
    assert_eq!((p.device_identity_kind, p.device_identity.len()), (1, 16));
}

#[test]
fn ct_pf_01_04_allocation_descriptor_and_pool_ownership() {
    let p = pool();
    let r = run(
        "alloc-desc/v1",
        ALLOCS,
        |b| decode_allocation_descriptor(b, opts()),
        Some(&|a| encode_allocation_descriptor(a).unwrap()),
        |_, a| a.check_pool(&p),
    );
    assert_eq!(r, (1, 8));
    // the valid allocation passes the same ownership check its negative fails
    alloc().check_pool(&p).unwrap();
}

#[test]
fn ct_pf_01_04_14_segment_header_and_ownership() {
    let (p, a) = (pool(), alloc());
    let r = run(
        "segment-header/v1",
        SEGS,
        |b| decode_segment_header(b, opts()),
        Some(&|s| encode_segment_header(s).unwrap()),
        |_, s| s.check_owner(&p, &a),
    );
    assert_eq!(r, (1, 32));
    let s = seg();
    s.check_owner(&p, &a).unwrap();
    assert_eq!(s.lane_class, LaneClass::SmallActiveIngest);
    // every ownership field is checked, each in isolation (CT-PF-14 unit half)
    let mutations: [Mutation<SegmentHeaderV1>; 5] = [
        ("pool", |s| s.pool_id[0] ^= 1),
        ("allocation", |s| s.allocation_id[0] ^= 1),
        ("tenant", |s| s.tenant_id[0] ^= 1),
        ("namespace", |s| s.namespace_id[0] ^= 1),
        ("allocation_generation", |s| s.allocation_generation += 1),
    ];
    for (what, m) in mutations {
        let mut bad = s.clone();
        m(&mut bad);
        assert_eq!(
            bad.check_owner(&p, &a).unwrap_err().code(),
            "PF_OWNERSHIP_MISMATCH",
            "{what}"
        );
    }
    // an allocation on another pool fails through the segment check too
    let mut other = a.clone();
    other.pool_id[0] ^= 1;
    assert_eq!(
        s.check_owner(&p, &other).unwrap_err().code(),
        "PF_OWNERSHIP_MISMATCH"
    );
}

#[test]
fn ct_pf_01_04_seal_index() {
    let (s, b) = (seg(), block());
    let r = run(
        "seal-index/v1",
        INDEXES,
        |x| decode_seal_index(x, &sha256),
        Some(&|ix: &SealIndexV1| {
            encode_seal_index(
                ix.segment_id,
                ix.segment_generation,
                ix.sealed_length,
                &ix.entries,
                &sha256,
            )
            .unwrap()
        }),
        |_, ix| verify_seal(&s, &b, ix, 24576),
    );
    assert_eq!(r, (1, 11));
    assert_eq!(index().entries.len(), 2);
}

#[test]
fn ct_pf_01_04_seal_block_and_verify_seal() {
    let (s, ix) = (seg(), index());
    let r = run(
        "seal-block/v1",
        BLOCKS,
        decode_seal_block,
        Some(&|b| encode_seal_block(b).unwrap()),
        |f, b| {
            let len: u64 = f.meta("file_len").unwrap().parse().unwrap();
            verify_seal(&s, b, &ix, len)
        },
    );
    assert_eq!(r, (1, 17));
    verify_seal(&s, &block(), &ix, 24576).unwrap();
}

#[test]
fn every_single_byte_flip_and_truncation_of_each_image_is_rejected() {
    let images = [
        one("pool-desc/v1", POOLS, "dev-pool.hex"),
        one("alloc-desc/v1", ALLOCS, "active.hex"),
        one("segment-header/v1", SEGS, "small-ingest.hex"),
        one("seal-block/v1", BLOCKS, "sealed.hex"),
    ];
    type Dec = fn(&[u8]) -> bool;
    let decs: [Dec; 4] = [
        |b| decode_pool_descriptor(b, DecodeOptions::default()).is_ok(),
        |b| decode_allocation_descriptor(b, DecodeOptions::default()).is_ok(),
        |b| decode_segment_header(b, DecodeOptions::default()).is_ok(),
        |b| decode_seal_block(b).is_ok(),
    ];
    for (img, dec) in images.iter().zip(decs) {
        assert_eq!(img.len(), 4096);
        assert!(dec(img), "positive control");
        for i in 0..img.len() {
            let mut b = img.clone();
            b[i] ^= 0x01;
            assert!(!dec(&b), "flip at {i} accepted");
        }
        for n in [0, 1, 255, 4091, 4095] {
            assert!(!dec(&img[..n]), "truncation to {n} accepted");
        }
        let mut long = img.clone();
        long.push(0);
        assert!(!dec(&long), "4097-byte image accepted");
    }
}

#[test]
fn seal_index_truncations_and_entry_rules() {
    let raw = one("seal-index/v1", INDEXES, "two-records.hex");
    for n in 0..raw.len() {
        assert!(
            decode_seal_index(&raw[..n], &sha256).is_err(),
            "truncation {n}"
        );
    }
    let (s, b, ix) = (seg(), block(), index());
    verify_seal(&s, &b, &ix, 24576).unwrap();
    // S4.12b C0: a kind-3 EC parity record is listed by a build that reads EC_FRAGMENT, and refused by any other
    let mut parity = ix.clone();
    parity.entries[0].kind = 3;
    assert_eq!(
        verify_seal(&s, &b, &parity, 24576).is_ok(),
        cfg!(feature = "ec-provisional"),
        "kind 3 in the seal index"
    );
    let cases: [Case<SealIndexV1>; 5] = [
        (
            "EC stripe descriptor kind",
            |x| x.entries[0].kind = 4,
            "PF_FORMAT_UNSUPPORTED",
        ),
        ("kind 0", |x| x.entries[0].kind = 0, "PF_FORMAT_UNSUPPORTED"),
        // an undefined flag bit is a required bit of a newer writer, never "torn" (SEAM-04 0.2 §3.7, §5)
        ("flags", |x| x.entries[0].flags = 1, "PF_FORMAT_UNSUPPORTED"),
        // header, seal block and index each verified, so a disagreement is unsupported, never torn (SEAM-04 0.3 §3.7)
        (
            "misaligned",
            |x| x.entries[1].offset += 512,
            "PF_FORMAT_UNSUPPORTED",
        ),
        (
            "beyond sealed_length",
            |x| x.entries[1].span = 12288,
            "PF_FORMAT_UNSUPPORTED",
        ),
    ];
    for (what, m, code) in cases {
        let mut bad = ix.clone();
        m(&mut bad);
        assert_eq!(
            verify_seal(&s, &b, &bad, 24576).unwrap_err().code(),
            code,
            "{what}"
        );
    }
    let mut other = b;
    other.segment_generation += 1;
    assert_eq!(
        verify_seal(&s, &other, &ix, 24576).unwrap_err().code(),
        "PF_FORMAT_UNSUPPORTED"
    );
}

#[test]
fn test_only_tlvs_need_fixture_mode_and_a_non_production_pool() {
    let mut p = pool();
    p.tlvs.push(nv_stx_format::record::Tlv {
        typ: 0xF001,
        flags: 0,
        value: vec![1],
    });
    // the encoder validates with default options, so it refuses the test-only TLV
    assert_eq!(
        encode_pool_descriptor(&p).unwrap_err().code(),
        "PF_FORMAT_UNSUPPORTED"
    );
    // build the image through a pool that carries a harmless TLV, then patch the type to the test-only range
    let mut q = pool();
    q.tlvs.push(nv_stx_format::record::Tlv {
        typ: 0x1001,
        flags: 0,
        value: vec![1],
    });
    let img = encode_pool_descriptor(&q).unwrap();
    let mut test_img = img.clone();
    test_img[256..258].copy_from_slice(&0xF001u16.to_le_bytes());
    let crc = crc32c_of(&test_img[..4092]);
    test_img[4092..].copy_from_slice(&crc.to_le_bytes());
    let fixture_mode = DecodeOptions {
        allow_test_tlvs: true,
    };
    assert_eq!(
        decode_pool_descriptor(&test_img, opts())
            .unwrap_err()
            .code(),
        "PF_FORMAT_UNSUPPORTED"
    );
    decode_pool_descriptor(&test_img, fixture_mode).unwrap();
    // the same TLV on a production-qualified pool is refused even in fixture mode
    let mut prod = test_img.clone();
    prod[90..92].copy_from_slice(&1u16.to_le_bytes());
    let crc = crc32c_of(&prod[..4092]);
    prod[4092..].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(
        decode_pool_descriptor(&prod, fixture_mode)
            .unwrap_err()
            .code(),
        "PF_FORMAT_UNSUPPORTED"
    );
}

fn crc32c_of(b: &[u8]) -> u32 {
    nv_stx_format::crc32c::crc32c(b)
}

/// SEAM-04 0.9 §3.7: the first record starts at `max(4096, record_alignment)`.
/// - PRESERVE: a 65536-aligned seal whose records start at 65536 verifies, and the golden 4096 seal is also accepted
///   under a 512 alignment.
/// - DENY: under a 512 alignment, an entry inside the header block (512 or 2048) is aligned, so only the first-record
///   bound refuses it. At 65536 every aligned offset ≥ 4096 is already ≥ 65536, so no DENY case exists there.
#[test]
fn ct_pf_01_first_record_offset() {
    for (align, want) in [
        (512, 4096),
        (1024, 4096),
        (4096, 4096),
        (8192, 8192),
        (16384, 16384),
        (65536, 65536),
    ] {
        assert_eq!(first_record_offset(align), want, "alignment {align}");
    }

    // PRESERVE at 65536: two 64 KiB records from 65536, the seal index at 196608, the seal block ends the file
    let mut h = seg();
    h.record_alignment = 65536;
    let a = 65536u64;
    let mut ix = index();
    ix.entries[0].offset = a;
    ix.entries[0].span = 65536;
    ix.entries[1].offset = 2 * a;
    ix.entries[1].span = 65536;
    ix.sealed_length = 3 * a;
    let b = SealBlockV1 {
        seal_index_offset: 3 * a,
        seal_index_span: 65536,
        sealed_length: 3 * a,
        ..block()
    };
    verify_seal(&h, &b, &ix, 4 * a + 4096).unwrap();

    // PRESERVE at 512: the golden seal (records from 4096) is valid under a smaller alignment too
    let mut h = seg();
    h.record_alignment = 512;
    verify_seal(&h, &block(), &index(), 24576).unwrap();

    // DENY at 512: a record inside the header block, aligned to 512, is refused as malformed
    for at in [512u64, 2048] {
        let mut ix = index();
        ix.entries[0].offset = at;
        ix.entries[0].span = 512;
        assert_eq!(
            verify_seal(&h, &block(), &ix, 24576).unwrap_err().code(),
            "PF_FORMAT_UNSUPPORTED",
            "entry at {at}"
        );
    }
}
