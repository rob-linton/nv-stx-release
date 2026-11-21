//! S4.18 T5-2: ImportRecord `0x0351`. GOLDEN: the two fixtures of `tools/fixture-ref/md_backup_import_body.py` decode
//! to the values built here and re-encode byte for byte. DENY: each v1 rule refused by `encode_body` (and so by every
//! writer).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::PathBuf;

use super::*;
use crate::records::publication::{decode_body, encode_body};

fn fixture(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/md/fixtures/backup-import-bodies/v1")
        .join(name);
    let hex = std::fs::read_to_string(p).unwrap();
    let hex = hex.trim();
    hex.as_bytes()
        .chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

fn mapping(src: &str, dst: &str, id: u8) -> ImportBucketMapping {
    ImportBucketMapping {
        source_bucket: src.into(),
        destination_bucket: dst.into(),
        destination_bucket_id: vec![id; 16],
    }
}

fn base(state: u32, check: u32, code: &str, mapping: Vec<ImportBucketMapping>) -> ImportRecord {
    ImportRecord {
        import_id: vec![0x1A; 16],
        export_id: vec![0xE7; 16],
        dest_id: vec![0xDE; 16],
        state,
        check,
        code: code.into(),
        objects_total: 3,
        objects_published: 0,
        mapping,
        manifest_digest: vec![0xD9; 32],
        anchor_spki_sha256: vec![0xA5; 32],
    }
}

fn admitted() -> ImportRecord {
    base(
        STATE_ADMITTED,
        0,
        "",
        vec![
            mapping("photos", "photos-copy", 0xB1),
            mapping("logs", "archive", 0xB2),
        ],
    )
}

fn refused() -> ImportRecord {
    base(STATE_REFUSED, 3, "BAK_TRUST_CLASS_MISMATCH", vec![])
}

#[test]
fn t52_golden_bodies_decode_to_the_values_and_reencode() {
    for (name, want) in [
        ("import-admitted.hex", admitted()),
        ("import-refused-i3.hex", refused()),
    ] {
        let bytes = fixture(name);
        assert_eq!(decode_body::<ImportRecord>(&bytes).unwrap(), want, "{name}");
        assert_eq!(encode_body(&want).unwrap(), bytes, "{name}");
    }
}

#[test]
fn t52_import_rules_are_refused() {
    type Edit<'a> = &'a dyn Fn(&mut ImportRecord);
    let cases: [(&str, ImportRecord, Edit<'_>); 14] = [
        ("zero import id", admitted(), &|r| r.import_id = vec![0; 16]),
        ("short export id", admitted(), &|r| {
            r.export_id = vec![1; 15]
        }),
        ("zero dest id", admitted(), &|r| r.dest_id = vec![0; 16]),
        ("state 0", admitted(), &|r| r.state = 0),
        ("reserved state 3", admitted(), &|r| r.state = 3),
        ("admitted with a check", admitted(), &|r| r.check = 1),
        ("admitted with a code", admitted(), &|r| {
            r.code = "BAK_IMPORT_NOT_ADMITTED".into()
        }),
        ("admitted without a mapping", admitted(), &|r| {
            r.mapping.clear()
        }),
        ("refused without a check", refused(), &|r| r.check = 0),
        ("refused check 6", refused(), &|r| r.check = 6),
        ("refused with a lowercase code", refused(), &|r| {
            r.code = "bak_x".into()
        }),
        ("refused having published", refused(), &|r| {
            r.objects_published = 1;
        }),
        ("published above total", admitted(), &|r| {
            r.objects_published = 4
        }),
        ("short manifest digest", admitted(), &|r| {
            r.manifest_digest = vec![1; 31]
        }),
    ];
    for (name, mut r, edit) in cases {
        edit(&mut r);
        assert!(encode_body(&r).is_err(), "{name}");
    }
    let mut r = admitted();
    r.anchor_spki_sha256 = vec![1; 33];
    assert!(encode_body(&r).is_err(), "long anchor digest");
    let mut r = admitted();
    r.mapping = (0..=64)
        .map(|i| mapping("a-bucket", "b-bucket", u8::try_from(i % 200 + 1).unwrap()))
        .collect();
    assert!(encode_body(&r).is_err(), "65 mapping entries");
    let mut r = admitted();
    r.mapping[1].destination_bucket_id = vec![0; 16];
    assert!(encode_body(&r).is_err(), "zero destination bucket id");
    let mut r = admitted();
    r.mapping[0].source_bucket.clear();
    assert!(encode_body(&r).is_err(), "empty source bucket");
}

#[test]
fn t52_allow_a_partly_published_admitted_import_and_every_refusal_check() {
    let mut r = admitted();
    r.objects_published = 3;
    assert_eq!(
        decode_body::<ImportRecord>(&encode_body(&r).unwrap()).unwrap(),
        r
    );
    for check in 1..=5 {
        let mut r = refused();
        r.check = check;
        r.code = "BAK_IMPORT_NOT_ADMITTED".into();
        assert!(encode_body(&r).is_ok(), "check {check}");
    }
}
