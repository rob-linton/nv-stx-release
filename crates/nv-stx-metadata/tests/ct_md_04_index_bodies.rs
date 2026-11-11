//! CT-MD-04 body half, SEAM-03 §3.6.5 / §3.11 (S4.2 slice (d)): IndexDefinition `0x51` (`0x031C`), IndexEntry `0x50`
//! (`0x031D`) and their keys.
//!
//! - **Golden.** `schemas/records/md/fixtures/index-bodies/v1/cases.hex` is laid by
//!   `tools/fixture-ref/md_index_bodies.py`, which writes the protobuf wire format and the §3.4 key bytes itself.
//!   - Every `ok` body case decodes to the value built here (independently of the reference) and re-encodes byte for
//!     byte; every `ok` key case equals the typed builder's bytes and passes the family registry.
//!   - Every negative is `MD_VALUE_MALFORMED`.
//! - **Order.** One (bucket, field, value) is one contiguous key range, in object-key order.
//! - **Non-vacuity:** the case counts are asserted.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{
    FAMILY_INDEX_DEFINITION, FAMILY_INDEX_ENTRY, IndexDefinitionKey, IndexEntryKey, NamespaceKey,
    Record,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::IndexValue;
use nv_stx_metadata::records::index::{
    FIELD_SIZE, INDEX_DEFINITION_SCHEMA_ID, INDEX_ENTRY_SCHEMA_ID, IndexDefinition, IndexEntry,
    IndexState, IndexWatermark, SourceKind,
};
use nv_stx_metadata::records::publication::{decode_body, encode_body};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, InternalGenerationId, NamespaceId, TenantId};
use nv_stx_types::name::ObjectKey;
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
        root().join("schemas/records/md/fixtures/index-bodies/v1/cases.hex"),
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

fn code(e: impl Into<NvStxError>) -> nv_stx_errors::ErrorCode {
    e.into().code()
}

fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    }
}

fn bucket() -> BucketId {
    BucketId::from_bytes([0x33; 16]).unwrap()
}

fn entry_key(value: &str, key: &[u8]) -> IndexEntryKey {
    IndexEntryKey {
        bucket: bucket(),
        field_id: 1,
        value: IndexValue::Str(value.to_owned()),
        key: ObjectKey::from_wire_bytes(key).unwrap(),
        generation: InternalGenerationId::from_bytes([0x47; 16]).unwrap(),
    }
}

fn size_key(size: u64, key: &[u8]) -> IndexEntryKey {
    IndexEntryKey {
        field_id: FIELD_SIZE,
        value: IndexValue::U64(size),
        ..entry_key("", key)
    }
}

fn wm() -> IndexWatermark {
    IndexWatermark {
        snapshot_ts: 7,
        frontier: vec![0, 1, 300],
    }
}

/// The value each `ok` case must decode to, or the key it must equal, built here without the reference.
fn expected(name: &str) -> Expect {
    let builtin = IndexDefinition::builtin_content_type([0x33; 16], IndexState::Ready, Some(wm()));
    match name {
        "builtin-ready" => Expect::Def(builtin),
        "builtin-building-no-watermark" => Expect::Def(IndexDefinition::builtin_content_type(
            [0x33; 16],
            IndexState::Building,
            None,
        )),
        "user-metadata-failed" => Expect::Def(IndexDefinition {
            source_kind: SourceKind::UserMetadata as u32,
            system_field: 0,
            user_metadata_name: "color".into(),
            value_type: 0x07,
            state: IndexState::Failed as u32,
            failure_reason: "backfill aborted".into(),
            ..builtin
        }),
        "building-with-resume" => Expect::Def(IndexDefinition {
            backfill_after: b"photos/a.jpg".to_vec(),
            ..IndexDefinition::builtin_content_type([0x33; 16], IndexState::Building, None)
        }),
        "building-resume-1024" => Expect::Def(IndexDefinition {
            backfill_after: vec![b'k'; 1024],
            ..IndexDefinition::builtin_content_type([0x33; 16], IndexState::Building, None)
        }),
        "entry-empty" => Expect::Entry,
        "entry-key-image-jpeg" => Expect::Key(
            entry_key("image/jpeg", b"photos/a.jpg")
                .encode_in(&ns())
                .unwrap(),
        ),
        "entry-key-nul-in-key" => {
            Expect::Key(entry_key("text/plain", b"a\0b").encode_in(&ns()).unwrap())
        }
        "definition-key" => Expect::Key(
            IndexDefinitionKey {
                bucket: bucket(),
                field_id: 1,
            }
            .encode_in(&ns())
            .unwrap(),
        ),
        // S4.2 (h): the built-in size index and its u64 entry keys
        "builtin-size-ready" => Expect::Def(IndexDefinition::builtin_size(
            [0x33; 16],
            IndexState::Ready,
            Some(wm()),
        )),
        "entry-key-size" => Expect::Key(
            size_key(1_048_576, b"photos/a.jpg")
                .encode_in(&ns())
                .unwrap(),
        ),
        "entry-key-size-max" => Expect::Key(size_key(u64::MAX, b"z").encode_in(&ns()).unwrap()),
        other => panic!("no expected value for ok case {other}"),
    }
}

enum Expect {
    Def(IndexDefinition),
    Entry,
    Key(Vec<u8>),
}

#[test]
fn ct_md_04_index_golden_cases() {
    let all = cases();
    let (mut ok, mut bad) = (0, 0);
    for c in &all {
        match (c.ok, c.message.as_str()) {
            (true, "IndexDefinition") => {
                let Expect::Def(want) = expected(&c.name) else {
                    panic!("{}", c.name)
                };
                assert_eq!(
                    decode_body::<IndexDefinition>(&c.bytes).unwrap(),
                    want,
                    "{}",
                    c.name
                );
                assert_eq!(encode_body(&want).unwrap(), c.bytes, "{}", c.name);
            }
            (true, "IndexEntry") => {
                assert!(matches!(expected(&c.name), Expect::Entry));
                assert_eq!(decode_body::<IndexEntry>(&c.bytes).unwrap(), IndexEntry {});
                assert_eq!(encode_body(&IndexEntry {}).unwrap(), c.bytes);
            }
            (true, "IndexEntryKey" | "IndexDefinitionKey") => {
                let Expect::Key(want) = expected(&c.name) else {
                    panic!("{}", c.name)
                };
                assert_eq!(want, c.bytes, "{}", c.name);
                let family = validate_key(&c.bytes).unwrap().1;
                assert_eq!(
                    family.name,
                    &c.message[..c.message.len() - "Key".len()],
                    "{}",
                    c.name
                );
            }
            (false, "IndexDefinition") => {
                let e = decode_body::<IndexDefinition>(&c.bytes).unwrap_err();
                assert_eq!(code(e), md::MD_VALUE_MALFORMED, "{}", c.name);
            }
            (false, "IndexEntry") => {
                let e = decode_body::<IndexEntry>(&c.bytes).unwrap_err();
                assert_eq!(code(e), md::MD_VALUE_MALFORMED, "{}", c.name);
            }
            (ok, m) => panic!("case {} has unknown message {m} (ok {ok})", c.name),
        }
        if c.ok {
            ok += 1;
        } else {
            bad += 1;
        }
    }
    // non-vacuity: the generator's counts
    assert_eq!((ok, bad), (12, 27));
}

/// S4.2 (h): a size entry key's typed value is big-endian, so the key order is (size, object key) and one size range
/// is one key range.
#[test]
fn ct_md_04_size_entries_order_by_size_then_key() {
    let k = |size: u64, key: &[u8]| size_key(size, key).encode_in(&ns()).unwrap();
    let ordered = [
        k(0, b"z"),
        k(255, b"a"),
        k(256, b"a"),
        k(256, b"b"),
        k(1 << 32, b"a"),
        k(u64::MAX, b"a"),
    ];
    assert!(ordered.windows(2).all(|w| w[0] < w[1]));
    // every size entry sorts after every content-type entry of the bucket (field 2 after field 1)
    assert!(entry_key("zzz", b"z").encode_in(&ns()).unwrap() < ordered[0]);
}

#[test]
fn ct_md_04_index_record_constants() {
    assert_eq!(<IndexDefinition as Record>::FAMILY, FAMILY_INDEX_DEFINITION);
    assert_eq!(
        <IndexDefinition as Record>::SCHEMA_ID,
        INDEX_DEFINITION_SCHEMA_ID
    );
    assert_eq!(<IndexEntry as Record>::FAMILY, FAMILY_INDEX_ENTRY);
    assert_eq!(<IndexEntry as Record>::SCHEMA_ID, INDEX_ENTRY_SCHEMA_ID);
    assert_eq!(
        (INDEX_DEFINITION_SCHEMA_ID, INDEX_ENTRY_SCHEMA_ID),
        (0x031C, 0x031D)
    );
    // R9's rule: a definition names the (bucket, field) it is stored under
    let d = IndexDefinition::builtin_content_type([0x33; 16], IndexState::Ready, Some(wm()));
    assert_eq!(
        d.self_key_in(&ns()).unwrap().unwrap(),
        IndexDefinitionKey {
            bucket: bucket(),
            field_id: 1
        }
        .encode_in(&ns())
        .unwrap()
    );
}

#[test]
fn ct_md_04_index_entries_of_one_value_are_one_range_in_key_order() {
    let k = |v: &str, key: &[u8]| entry_key(v, key).encode_in(&ns()).unwrap();
    let (a, b, c) = (
        k("image/jpeg", b"a"),
        k("image/jpeg", b"a\0"),
        k("image/jpeg", b"b"),
    );
    assert!(a < b && b < c, "object-key order within one value");
    // every key of another value sorts outside [a, c]: a shorter prefix value, a longer one, a later one
    for other in [
        k("image/jpe", b"z"),
        k("image/jpegx", b"a"),
        k("image/png", b"a"),
    ] {
        assert!(other < a || other > c);
    }
    // a value above the 512-byte typed bound cannot form a key (it is never indexed and never queried)
    assert!(entry_key(&"x".repeat(513), b"a").encode_in(&ns()).is_err());
}
