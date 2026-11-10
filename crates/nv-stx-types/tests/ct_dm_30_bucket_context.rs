//! CT-DM-30 (INV-DM-43; SEAM-02 0.10): `BucketContext` and its parts. The expected bytes are written out by hand from
//! the §3.13 field order and the §3.16 rows (2-byte variant codes, 16-byte IDs, 8-byte big-endian generations,
//! 4-byte `ReprTag`); they are not produced by this crate's encoder. The admitted code sets are checked against the
//! §3.11 table parsed from the seam document.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use nv_stx_types::generation::{BucketGeneration, PipelineGeneration};
use nv_stx_types::id::{
    BucketEncryptionProfileId, BucketId, PackageId, ReleaseId, SecurityDomainId,
};
use nv_stx_types::{
    ArtifactDigest, BucketContext, BucketEncryptionSummary, Cbe, CodecSelection, DedupSelection,
    DomainError, EncryptionSummary, ProviderRef, ReprTag, Selection,
};

const SEAM02: &str = include_str!("../../../PLANS/architecture/seams/SEAM-02-domain-model.md");

fn provider() -> ProviderRef {
    ProviderRef {
        package: PackageId::from_bytes([0x44; 16]).unwrap(),
        release: ReleaseId::from_bytes([0x55; 16]).unwrap(),
        release_digest: ArtifactDigest::from_cbe([0x66; 32]),
    }
}

fn tag(code: u16) -> ReprTag {
    ReprTag { code, version: 1 }
}

fn summary(mode: EncryptionSummary) -> BucketEncryptionSummary {
    BucketEncryptionSummary {
        id: BucketEncryptionProfileId::from_bytes([0x22; 16]).unwrap(),
        mode,
        security_domain: SecurityDomainId::from_bytes([0x33; 16]).unwrap(),
    }
}

fn ctx(
    dedup: Selection<DedupSelection>,
    comp: Selection<CodecSelection>,
    enc: EncryptionSummary,
) -> BucketContext {
    BucketContext {
        bucket: BucketId::from_bytes([0x11; 16]).unwrap(),
        bucket_generation: BucketGeneration::new(5).unwrap(),
        pipeline_generation: PipelineGeneration::new(7).unwrap(),
        deduplication: dedup,
        compression: comp,
        encryption: summary(enc),
    }
}

/// The hand-written prefix: bucket 16, bucket_generation 5, pipeline_generation 7.
fn head() -> Vec<u8> {
    let mut v = vec![0x11; 16];
    v.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 5]);
    v.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 7]);
    v
}

/// The hand-written ProviderRef: package 16, release 16, digest 32.
fn provider_bytes() -> Vec<u8> {
    let mut v = vec![0x44; 16];
    v.extend_from_slice(&[0x55; 16]);
    v.extend_from_slice(&[0x66; 32]);
    v
}

fn none_bytes() -> Vec<u8> {
    let mut v = head();
    v.extend_from_slice(&[0x00, 0x01]); // deduplication: None
    v.extend_from_slice(&[0x00, 0x01]); // compression: None
    v.extend_from_slice(&[0x22; 16]); // encryption id
    v.extend_from_slice(&[0x00, 0x01]); // mode: None
    v.extend_from_slice(&[0x33; 16]); // security_domain
    v
}

fn full_bytes() -> Vec<u8> {
    let mut v = head();
    v.extend_from_slice(&[0x00, 0x02]);
    v.extend_from_slice(&provider_bytes());
    v.extend_from_slice(&[0x03, 0x02, 0x00, 0x01]); // fixed-size v1
    v.extend_from_slice(&[0x00, 0x02]);
    v.extend_from_slice(&provider_bytes());
    v.extend_from_slice(&[0x01, 0x02, 0x00, 0x01]); // lz4 v1
    v.extend_from_slice(&[0x22; 16]);
    v.extend_from_slice(&[0x00, 0x02, 0x02, 0x02, 0x00, 0x01]); // Encrypted, aes-256-gcm v1
    v.extend_from_slice(&[0x33; 16]);
    v
}

fn full() -> BucketContext {
    ctx(
        Selection::Selected(DedupSelection::new(provider(), tag(0x0302)).unwrap()),
        Selection::Selected(CodecSelection::new(provider(), tag(0x0102)).unwrap()),
        EncryptionSummary::encrypted(tag(0x0202)).unwrap(),
    )
}

#[test]
fn ct_dm_30_preserve_hand_written_bytes_both_ways() {
    let none = ctx(Selection::None, Selection::None, EncryptionSummary::None);
    assert_eq!(none.to_cbe_vec(), none_bytes());
    assert_eq!(none_bytes().len(), 70);
    assert_eq!(BucketContext::from_cbe_slice(&none_bytes()).unwrap(), none);

    let full = full();
    assert_eq!(full.to_cbe_vec(), full_bytes());
    assert_eq!(full_bytes().len(), 210);
    assert_eq!(BucketContext::from_cbe_slice(&full_bytes()).unwrap(), full);

    // third-party ranges are accepted structurally (admission of the provider is EXT/namespace policy)
    assert!(CodecSelection::new(provider(), tag(0x0180)).is_ok());
    assert!(CodecSelection::new(provider(), tag(0x01FF)).is_ok());
    assert!(EncryptionSummary::encrypted(tag(0x0280)).is_ok());
    assert!(EncryptionSummary::encrypted(tag(0x02FF)).is_ok());
}

fn unknown(code: u16) -> DomainError {
    DomainError::UnknownRepresentation { code }
}

#[test]
fn ct_dm_30_deny_codes_on_construction() {
    // the family's none code, wrong families, reserved first-party codes, 0x0000
    for c in [0x0000, 0x0101, 0x0103, 0x017F, 0x0202, 0x0302, 0x0100] {
        assert_eq!(
            CodecSelection::new(provider(), tag(c)),
            Err(unknown(c)),
            "codec {c:#06x}"
        );
    }
    for c in [0x0000, 0x0301, 0x0303, 0x0102, 0x0300, 0x0380] {
        assert_eq!(
            DedupSelection::new(provider(), tag(c)),
            Err(unknown(c)),
            "chunking {c:#06x}"
        );
    }
    // 0x0203 is the backup-segment suite, never a bucket payload suite
    for c in [0x0000, 0x0201, 0x0203, 0x0204, 0x027F, 0x0102] {
        assert_eq!(
            EncryptionSummary::encrypted(tag(c)),
            Err(unknown(c)),
            "suite {c:#06x}"
        );
    }
}

#[test]
fn ct_dm_30_deny_bytes_on_decode() {
    let full = full_bytes();
    // the dedup chunking (bytes 98..100 of the full form: head 32, variant 2, provider 64) replaced by raw-framing
    let mut b = full.clone();
    assert_eq!(&b[98..100], &[0x03, 0x02]);
    b[99] = 0x01;
    assert_eq!(BucketContext::from_cbe_slice(&b), Err(unknown(0x0301)));
    // the codec (bytes 168..170) replaced by none 0x0101
    let mut b = full.clone();
    assert_eq!(&b[168..170], &[0x01, 0x02]);
    b[169] = 0x01;
    assert_eq!(BucketContext::from_cbe_slice(&b), Err(unknown(0x0101)));
    // the suite (bytes 190..192) replaced by the backup-segment suite 0x0203
    let mut b = full.clone();
    assert_eq!(&b[190..192], &[0x02, 0x02]);
    b[191] = 0x03;
    assert_eq!(BucketContext::from_cbe_slice(&b), Err(unknown(0x0203)));
    // a codec code of 0x0000: missing, never unknown or `none` (SEAM-02 §3.11; CT-DM-07)
    let mut b = full.clone();
    b[168] = 0;
    b[169] = 0;
    assert_eq!(
        BucketContext::from_cbe_slice(&b),
        Err(DomainError::MissingRepresentation)
    );
    // selection and mode variant codes 0x0000 and 0x0003
    for (at, v) in [(32usize, 0u8), (32, 3), (188, 0), (188, 3)] {
        let mut b = full.clone();
        b[at] = 0;
        b[at + 1] = v;
        assert_eq!(
            BucketContext::from_cbe_slice(&b),
            Err(DomainError::MalformedEncoding),
            "variant {v} at {at}"
        );
    }
    // an all-zero bucket ID, a zero generation
    let mut b = none_bytes();
    b[..16].fill(0);
    assert!(BucketContext::from_cbe_slice(&b).is_err());
    let mut b = none_bytes();
    b[23] = 0;
    assert!(BucketContext::from_cbe_slice(&b).is_err());
    // truncation and trailing bytes
    assert!(BucketContext::from_cbe_slice(&full[..209]).is_err());
    let mut b = full;
    b.push(0);
    assert_eq!(
        BucketContext::from_cbe_slice(&b),
        Err(DomainError::MalformedEncoding)
    );
}

/// The §3.11 table rows of families 0x01-0x03, parsed from the seam document: `(from, to, name cell, status cell)`.
fn table_rows() -> Vec<(u16, u16, String, String)> {
    let start = SEAM02.find("### 3.11 ").unwrap();
    let end = start + SEAM02[start..].find("### 3.12 ").unwrap();
    let mut out = vec![];
    for line in SEAM02[start..end].lines() {
        let c: Vec<&str> = line.split('|').map(str::trim).collect();
        // skip the header, the separator and the "0x05xx, 0x06xx" reserved-family row
        if c.len() < 6 || !c[1].starts_with("0x0") || c[1].contains("xx") {
            continue;
        }
        let first = c[1].split(" / ").next().unwrap();
        let (a, b) = first.split_once('-').unwrap_or((first, first));
        let p = |s: &str| u16::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
        let (from, to) = (p(a), p(b));
        if (0x01..=0x03).contains(&(from >> 8)) {
            out.push((from, to, c[3].to_owned(), c[5].to_owned()));
        }
    }
    out
}

#[test]
fn ct_dm_30_code_sets_follow_the_section_3_11_table() {
    let rows = table_rows();
    assert!(rows.len() >= 10, "parsed {rows:?}");
    for (from, to, name, status) in rows {
        let family = from >> 8;
        let none = name.contains("`none`") || name.contains("raw-framing");
        let reserved = name.contains("reserved") || status.contains("reserved");
        let third_party = name.contains("third-party");
        let backup = name.contains("backup segment");
        for code in [from, to] {
            let expect = !none && !reserved && !backup || third_party;
            let got = match family {
                0x01 => tag(code).is_selectable_codec(),
                0x02 => tag(code).is_payload_suite(),
                _ => tag(code).is_selectable_chunking(),
            };
            // the encryption row "0x0204-0x027F / 0x0280-0x02FF" lists the first-party reserved range first
            let expect = if family == 0x02 && name.contains("reserved first-party / third-party") {
                false
            } else {
                expect
            };
            assert_eq!(got, expect, "{code:#06x} ({name}, {status})");
        }
    }
    // the third-party encryption range, from the second half of that row
    assert!(tag(0x0280).is_payload_suite() && tag(0x02FF).is_payload_suite());
}
