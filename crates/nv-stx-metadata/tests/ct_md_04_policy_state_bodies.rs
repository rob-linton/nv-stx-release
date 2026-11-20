//! CT-MD-04 body half, SEAM-03 0.16 §3.6.11: the ReadPolicyState read-set bodies, BucketNameCatalog `0x02`
//! (`0x0308`), BucketRecord `0x03` (`0x0309`), PolicyDocument `0x06` (`0x030A`) and S3CredentialById `0x45` (`0x030B`).
//!
//! - **Golden.** `schemas/records/md/fixtures/policy-state-bodies/v1/cases.hex` is laid by
//!   `tools/fixture-ref/md_policy_bodies.py`, which writes the protobuf wire format and the SEAM-02 `BucketContext`
//!   DM-CBE itself.
//!   - Every `ok` case decodes to the value built here (independently of the reference) and re-encodes byte for byte.
//!   - Every negative is `MD_VALUE_MALFORMED` (R1, R2, R4, R13-R16).
//! - **R15 bounds** with built values: 20,480 bytes accepted, 20,481 refused, by the reader and the writer.
//! - **Registry:** `key-layout.v1.toml` lists exactly these schemas for the four families, as the `Record` constants say.
//! - **Non-vacuity:** the case counts are asserted.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_errors::md;
use nv_stx_metadata::authority::{
    FAMILY_BUCKET_NAME_CATALOG, FAMILY_BUCKET_RECORD, FAMILY_POLICY_DOCUMENT,
    FAMILY_S3_CREDENTIAL_BY_ID, Record,
};
use nv_stx_metadata::records::policy_state::{
    BucketNameEntry, BucketRecord, BucketState, MAX_POLICY_DOCUMENT_LEN, PolicyDocument,
    S3CredentialById, Versioning,
};
use nv_stx_metadata::records::publication::{Body, decode_body, encode_body};
use nv_stx_types::generation::{BucketGeneration, PipelineGeneration};
use nv_stx_types::id::{BucketEncryptionProfileId, BucketId, SecurityDomainId};
use nv_stx_types::profile::Selection;
use nv_stx_types::repr::ReprTag;
use nv_stx_types::{BucketContext, BucketEncryptionSummary, Cbe, EncryptionSummary, PayloadSuite};
use std::fmt::Debug;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Case {
    name: String,
    message: String,
    ok: bool,
    bytes: Vec<u8>,
}

fn cases() -> Vec<Case> {
    let text = std::fs::read_to_string(
        root().join("schemas/records/md/fixtures/policy-state-bodies/v1/cases.hex"),
    )
    .unwrap();
    let mut out = Vec::new();
    for block in text.split("\n\n").filter(|b| b.contains("# name: ")) {
        let (mut name, mut message, mut expect, mut hex) = (None, None, None, String::new());
        for line in block.lines() {
            if let Some(v) = line.strip_prefix("# name: ") {
                name = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("# message: ") {
                message = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("# expect: ") {
                expect = Some(v.to_string());
            } else if !line.starts_with('#') && line != "-" {
                hex.push_str(line.trim());
            }
        }
        let expect = expect.unwrap();
        assert!(expect == "ok" || expect == "MD_VALUE_MALFORMED", "{expect}");
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        out.push(Case {
            name: name.unwrap(),
            message: message.unwrap(),
            ok: expect == "ok",
            bytes,
        });
    }
    out
}

const BUCKET: [u8; 16] = [0x42; 16];

fn context(encrypted: bool) -> BucketContext {
    BucketContext {
        bucket: BucketId::from_bytes(BUCKET).unwrap(),
        bucket_generation: BucketGeneration::new(5).unwrap(),
        pipeline_generation: PipelineGeneration::new(2).unwrap(),
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: BucketEncryptionProfileId::from_bytes([0x0E; 16]).unwrap(),
            mode: if encrypted {
                EncryptionSummary::Encrypted {
                    suite: PayloadSuite::new(ReprTag {
                        code: 0x0202,
                        version: 1,
                    })
                    .unwrap(),
                }
            } else {
                EncryptionSummary::None
            },
            security_domain: SecurityDomainId::from_bytes([0x0C; 16]).unwrap(),
        },
    }
}

fn record() -> BucketRecord {
    BucketRecord {
        bucket_id: BUCKET.to_vec(),
        name: b"photos".to_vec(),
        owner_principal: vec![0x50; 16],
        created_at_ns: 1_793_000_000_000_000_000,
        versioning: Versioning::Enabled as i32,
        encryption_profile: vec![0x0E; 16],
        pipeline_generation: 2,
        bucket_policy_generation: 7,
        state: BucketState::Active as i32,
        context: context(false).to_cbe_vec(),
        folders_ever: false,
        require_whole_sha256: false,
        provider_attachment: Vec::new(),
    }
}

/// Decodes `c` as `T`; an ok case must equal `want` and re-encode byte for byte, also through `Record`.
fn check_case<T: Body + Record + Debug + PartialEq>(c: &Case, want: Option<T>) {
    if c.ok {
        let got: T = decode_body(&c.bytes).unwrap_or_else(|e| panic!("{}: {e:?}", c.name));
        assert_eq!(&got, want.as_ref().unwrap(), "{}", c.name);
        assert_eq!(encode_body(&got).unwrap(), c.bytes, "{}: re-encode", c.name);
        let mut out = Vec::new();
        Record::encode_body(&got, &mut out).unwrap();
        assert_eq!(out, c.bytes, "{}", c.name);
        assert_eq!(<T as Record>::decode_body(&out, 1).unwrap(), got);
    } else {
        let err = decode_body::<T>(&c.bytes).expect_err(&c.name);
        assert_eq!(
            nv_stx_errors::NvStxError::from(err).code(),
            md::MD_VALUE_MALFORMED,
            "{}",
            c.name
        );
    }
}

#[test]
fn ct_md_04_policy_state_bodies_golden() {
    let all = cases();
    let (ok, bad): (Vec<_>, Vec<_>) = all.iter().partition(|c| c.ok);
    // S4.7 adds field 11 (`folders_ever`): one ok case (true) and one negative (false written explicitly); q143 PR 3 adds
    // field 12 (`require_whole_sha256`) the same way
    assert_eq!((ok.len(), bad.len()), (8, 37), "case set changed");
    for c in &all {
        match (c.message.as_str(), c.name.as_str()) {
            ("BucketNameEntry", n) => check_case(
                c,
                (n == "catalog").then(|| BucketNameEntry {
                    bucket_id: BUCKET.to_vec(),
                    owner_principal: vec![0x50; 16],
                    generation: 5,
                    encryption_profile: vec![0x0E; 16],
                }),
            ),
            ("BucketRecord", "record-plain") => check_case(c, Some(record())),
            ("BucketRecord", "record-encrypted-pre-epoch") => check_case(
                c,
                Some(BucketRecord {
                    created_at_ns: -1,
                    versioning: Versioning::Suspended as i32,
                    state: BucketState::Deleting as i32,
                    context: context(true).to_cbe_vec(),
                    ..record()
                }),
            ),
            // S4.6 Object Lock slice 2: field 64 holds one ProviderAttachment, written out byte by byte here (struct
            // header 0x0203 v1, package 00..01, release 00..02, digest 32 x 0x5A, schema 1, one payload byte 0x01)
            ("BucketRecord", "record-lock-enabled") => check_case(
                c,
                Some(BucketRecord {
                    provider_attachment: [
                        &[0x02, 0x03, 0x00, 0x01][..],
                        &[0; 15],
                        &[1],
                        &[0; 15],
                        &[2],
                        &[0x5A; 32],
                        &[0x00, 0x01, 0x00, 0x01, 0x01],
                    ]
                    .concat(),
                    ..record()
                }),
            ),
            // S4.7: field 11, the bucket has had a folder
            ("BucketRecord", "record-folders-ever") => check_case(
                c,
                Some(BucketRecord {
                    folders_ever: true,
                    ..record()
                }),
            ),
            // q143 PR 3: field 12, every PUT into the bucket gets a SHA-256 permit
            ("BucketRecord", "record-require-whole-sha256") => check_case(
                c,
                Some(BucketRecord {
                    require_whole_sha256: true,
                    ..record()
                }),
            ),
            ("BucketRecord", _) => check_case::<BucketRecord>(c, None),
            ("PolicyDocument", n) => check_case(
                c,
                (n == "policy-document").then(|| PolicyDocument {
                    document: br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#.to_vec(),
                }),
            ),
            ("S3CredentialById", n) => check_case(
                c,
                (n == "credential-by-id").then(|| S3CredentialById {
                    access_key_id: b"NXAAAAAAAAAAAAAAAAAA".to_vec(),
                }),
            ),
            (m, n) => panic!("{n}: unknown message {m}"),
        }
    }
}

/// The golden case named `name`.
fn case(name: &str) -> Case {
    cases().into_iter().find(|c| c.name == name).unwrap()
}

/// q143 PR 3 (nv-stx's condition (a) 1-2, nv-stx5's condition 2), Rule (SEAM-03 §3.6.11 R4):
/// - PRESERVE: a record written before field 12 (`record-plain`) decodes under this code with the flag clear and
///   re-encodes byte for byte, so the new reader changes nothing for an old record;
/// - set, then clear: the cleared record is byte-identical to the one before the set (the field is removed, never
///   written false), so an older reader can read it again;
/// - DENY: an encoded explicit false is non-canonical and refused `MD_VALUE_MALFORMED`, alone and after field 11.
#[test]
fn q143_require_whole_sha256_absent_means_false_and_clears_byte_identical() {
    let plain = case("record-plain");
    let old: BucketRecord = decode_body(&plain.bytes).unwrap();
    assert!(!old.require_whole_sha256);
    assert_eq!(encode_body(&old).unwrap(), plain.bytes, "PRESERVE");
    // set: exactly the golden `record-require-whole-sha256` bytes, the old bytes plus `60 01`
    let set = BucketRecord {
        require_whole_sha256: true,
        ..old.clone()
    };
    let set_bytes = encode_body(&set).unwrap();
    assert_eq!(set_bytes, case("record-require-whole-sha256").bytes);
    assert_eq!(set_bytes, [plain.bytes.as_slice(), &[0x60, 0x01]].concat());
    // clear: back to the old bytes
    let cleared = BucketRecord {
        require_whole_sha256: false,
        ..decode_body::<BucketRecord>(&set_bytes).unwrap()
    };
    assert_eq!(
        encode_body(&cleared).unwrap(),
        plain.bytes,
        "a clear is byte-identical"
    );
    // DENY: an explicit false, alone or after field 11, is refused
    for body in [
        [plain.bytes.as_slice(), &[0x60, 0x00]].concat(),
        [plain.bytes.as_slice(), &[0x58, 0x01, 0x60, 0x00]].concat(),
    ] {
        let err = decode_body::<BucketRecord>(&body).unwrap_err();
        assert_eq!(
            nv_stx_errors::NvStxError::from(err).code(),
            md::MD_VALUE_MALFORMED
        );
    }
}

#[test]
fn r15_document_bound_for_readers_and_writers() {
    // PRESERVE: exactly 20,480 bytes is accepted by both sides
    let max = PolicyDocument {
        document: vec![b'a'; MAX_POLICY_DOCUMENT_LEN],
    };
    let bytes = encode_body(&max).unwrap();
    assert_eq!(decode_body::<PolicyDocument>(&bytes).unwrap(), max);
    // DENY: one byte more is refused by the writer, and by the reader when another writer stored it
    let over = PolicyDocument {
        document: vec![b'a'; MAX_POLICY_DOCUMENT_LEN + 1],
    };
    assert!(encode_body(&over).is_err());
    let mut out = Vec::new();
    assert!(Record::encode_body(&over, &mut out).is_err() && out.is_empty());
    let raw = prost::Message::encode_to_vec(&over);
    let err = decode_body::<PolicyDocument>(&raw).unwrap_err();
    assert_eq!(
        nv_stx_errors::NvStxError::from(err).code(),
        md::MD_VALUE_MALFORMED
    );
}

#[test]
fn registry_lists_these_schemas() {
    let text =
        std::fs::read_to_string(root().join("schemas/records/md/key-layout.v1.toml")).unwrap();
    let want = [
        (
            FAMILY_BUCKET_NAME_CATALOG,
            <BucketNameEntry as Record>::SCHEMA_ID,
            "BucketNameEntry",
        ),
        (
            FAMILY_BUCKET_RECORD,
            <BucketRecord as Record>::SCHEMA_ID,
            "BucketRecord",
        ),
        (
            FAMILY_POLICY_DOCUMENT,
            <PolicyDocument as Record>::SCHEMA_ID,
            "PolicyDocument",
        ),
        (
            FAMILY_S3_CREDENTIAL_BY_ID,
            <S3CredentialById as Record>::SCHEMA_ID,
            "S3CredentialById",
        ),
    ];
    for (family, sid, message) in want {
        let line = text
            .lines()
            .find(|l| {
                l.contains("domain = \"namespace\"")
                    && l.contains(&format!("tag = 0x{family:02X},"))
            })
            .unwrap_or_else(|| panic!("no registry row for 0x{family:02X}"));
        let entry = format!(
            "schemas = [{{ id = 0x{sid:04X}, version = 1, file = \"policy-state.v1.proto\", message = \"{message}\" }}]"
        );
        assert!(line.contains(&entry), "0x{family:02X}: {line}");
    }
    assert_eq!(
        (
            <BucketNameEntry as Record>::SCHEMA_VERSION,
            <BucketRecord as Record>::SCHEMA_VERSION,
            <PolicyDocument as Record>::SCHEMA_VERSION,
            <S3CredentialById as Record>::SCHEMA_VERSION
        ),
        (1, 1, 1, 1)
    );
}
