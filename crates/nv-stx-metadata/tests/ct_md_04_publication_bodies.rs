//! CT-MD-04 body half (SEAM-03 0.9 §3.6.11; R5 as of 0.20; R19 since 0.24): the six publication body schemas v1.
//!
//! - Golden: `schemas/records/md/fixtures/publication-bodies/v1/` is laid by `tools/fixture-ref/md_bodies.py`, which
//!   writes the protobuf wire format itself. Every `ok` fixture decodes to the values built here (independently of the
//!   reference) and re-encodes byte for byte; every negative is `MD_VALUE_MALFORMED` (R1-R8).
//! - Writers are held to the same rules: `encode_body` refuses what `decode_body` refuses.
//! - Non-vacuity: the fixture set is counted, and every `ok` fixture must have an expected value here.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_metadata::MdCodecError;
use nv_stx_metadata::records::publication::{
    Body, Checksum, HeadSummary, INLINE_PAYLOAD_MAX, ManifestRootRef, MetadataEntry, ObjectHead,
    ObjectVersion, ObjectVersionOrder, PolicyStripe, PublicationMarker, Representation,
    VersionReleaseRow, decode_body, decode_object_head, encode_body,
};
use nv_stx_types::id::{BindingId, PackageId, ReceiptId, ReleaseId};
use nv_stx_types::processing::{EvidenceState, ReceiptRef, ReleaseState};
use nv_stx_types::{ArtifactDigest, Cbe, ProviderAttachment, ProviderRef};
use prost::Message;
use std::path::PathBuf;

struct Fixture {
    name: String,
    message: String,
    ok: bool,
    bytes: Vec<u8>,
}

fn load() -> Vec<Fixture> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/md/fixtures/publication-bodies/v1");
    let mut out = Vec::new();
    for e in std::fs::read_dir(&d).unwrap_or_else(|e| panic!("{}: {e}", d.display())) {
        let text = std::fs::read_to_string(e.unwrap().path()).unwrap();
        let (mut name, mut message, mut expect, mut hex) = (None, None, None, String::new());
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("# name: ") {
                name = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("# message: ") {
                message = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("# expect: ") {
                expect = Some(v.to_string());
            } else if !line.starts_with('#') && line != "-" {
                hex.push_str(line);
            }
        }
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let expect = expect.unwrap();
        assert!(expect == "ok" || expect == "MD_VALUE_MALFORMED", "{expect}");
        out.push(Fixture {
            name: name.unwrap(),
            message: message.unwrap(),
            ok: expect == "ok",
            bytes,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

const T0: i64 = 1_793_664_000_000_000_000;

fn b(byte: u8, n: usize) -> Vec<u8> {
    vec![byte; n]
}

fn manifest() -> ManifestRootRef {
    ManifestRootRef {
        manifest_id: b(0x64, 16),
        page_count: 3,
        root_digest: b(0x68, 32),
        page_format_version: 1,
    }
}

fn repr() -> Representation {
    Representation {
        encryption_profile: b(0x67, 16),
        pipeline_digest_alg: 1,
        pipeline_digest: b(0x69, 32),
        record_format_version: 1,
    }
}

fn head_object() -> ObjectHead {
    ObjectHead {
        current: b(0x61, 16),
        current_kind: 1,
        last_version_seq: 7,
        null_version: b(0x62, 16),
        manifest_root: Some(manifest()),
        summary: Some(HeadSummary {
            logical_length: 1_048_576,
            etag: b"\"abc\"".to_vec(),
            last_modified_ns: T0,
            storage_class: 1,
            tso_ordered: false,
        }),
        head_revision: 9,
        last_commit_id: b(0x63, 16),
        payload_inline: false,
        cleared_at_tso: 0,
    }
}

fn version_object() -> ObjectVersion {
    ObjectVersion {
        generation: b(0x61, 16),
        version_seq: 7,
        public_version: 2,
        kind: 1,
        commit_id: b(0x63, 16),
        committed_at_ns: T0,
        logical_length: 1_048_576,
        etag: b"\"abc\"".to_vec(),
        checksums: vec![Checksum {
            alg: 1,
            scope: 1,
            value: b(0x6A, 4),
        }],
        content_type: b"image/jpeg".to_vec(),
        system_metadata: vec![],
        user_metadata: vec![MetadataEntry {
            name: b"color".to_vec(),
            value: b"blue".to_vec(),
        }],
        manifest_root: Some(manifest()),
        representation: Some(repr()),
        policy_generation: 3,
        pipeline_generation: 1,
        placement_generation: 2,
        binding_set_generation: 0,
        owner_principal: b(0x66, 16),
        // R19 (0.24): absent, no whole-object digest recorded
        payload_sha256: vec![],
        // B4: absent, the bytes are in the manifest's records
        inline_payload: vec![],
        // q87 MP2: absent, not a Complete's version
        upload_id: vec![],
        // S3.5 slice 2: absent, an ordinary (not derived) version
        lineage_ref: vec![],
        // R5 (0.20): absent, the zero-plugin state
        provider_attachment: vec![],
    }
}

/// R19's filler digest, as the oracle lays it: the 32 distinct bytes 0x80..=0x9F.
fn payload_sha() -> Vec<u8> {
    (0x80..0xA0u8).collect()
}

/// The oracle's provider: package `00..01`, release `00..02`, digest 32 x 0x5A.
fn attachment(schema: u16, payload: Vec<u8>) -> Vec<u8> {
    let mut package = [0u8; 16];
    package[15] = 1;
    let mut release = [0u8; 16];
    release[15] = 2;
    let provider = ProviderRef {
        package: PackageId::from_bytes(package).unwrap(),
        release: ReleaseId::from_bytes(release).unwrap(),
        release_digest: ArtifactDigest::from_cbe([0x5A; 32]),
    };
    ProviderAttachment::new(provider, schema, payload)
        .unwrap()
        .to_cbe_vec()
}

/// The largest attachment: schema 0xFFFF and 1,024 payload bytes `i % 251`, 1,096 bytes encoded.
fn attachment_max() -> Vec<u8> {
    let payload = (0..1024usize).map(|i| (i % 251) as u8).collect();
    attachment(0xFFFF, payload)
}

fn marker() -> PublicationMarker {
    PublicationMarker {
        commit_id: b(0x63, 16),
        outcome: 1,
        bucket_id: b(0x65, 16),
        key: b"photos/a\x00b.jpg".to_vec(),
        generation: b(0x61, 16),
        expires_after_ns: T0 + 7 * 86_400 * 1_000_000_000,
    }
}

fn release() -> VersionReleaseRow {
    VersionReleaseRow {
        release_state: 1,
        required_receipts: vec![],
        binding_set_generation: 4,
        changed_at_ns: T0,
    }
}

/// Checks one positive fixture against its expected value: decode equals, re-encode is byte-identical.
fn expect_ok<B: Body + std::fmt::Debug + PartialEq>(f: &Fixture, want: &B) {
    let got: B = decode_body(&f.bytes).unwrap_or_else(|e| panic!("{}: {e:?}", f.name));
    assert_eq!(&got, want, "{}", f.name);
    assert_eq!(encode_body(want).unwrap(), f.bytes, "{}: encode", f.name);
}

fn positive(f: &Fixture) {
    match f.name.as_str() {
        "object-head-object" => expect_ok(f, &head_object()),
        "object-head-delete-marker" => expect_ok(
            f,
            &ObjectHead {
                current_kind: 2,
                last_version_seq: 8,
                null_version: vec![],
                manifest_root: None,
                summary: Some(HeadSummary {
                    logical_length: 0,
                    etag: vec![],
                    last_modified_ns: T0,
                    storage_class: 0,
                    tso_ordered: false,
                }),
                head_revision: 10,
                ..head_object()
            },
        ),
        "object-head-no-current" => expect_ok(
            f,
            &ObjectHead {
                last_version_seq: 8,
                head_revision: 11,
                last_commit_id: b(0x63, 16),
                ..ObjectHead::default()
            },
        ),
        "object-version-object" => expect_ok(f, &version_object()),
        "object-version-delete-marker" => expect_ok(
            f,
            &ObjectVersion {
                version_seq: 8,
                kind: 2,
                logical_length: 0,
                etag: vec![],
                checksums: vec![],
                content_type: vec![],
                user_metadata: vec![],
                manifest_root: None,
                pipeline_generation: 0,
                placement_generation: 0,
                ..version_object()
            },
        ),
        "object-version-at-bounds" => expect_ok(
            f,
            &ObjectVersion {
                etag: b(0x45, 64),
                content_type: b(0x74, 1024),
                checksums: (0..8u8)
                    .map(|i| Checksum {
                        alg: u32::from(i) + 1,
                        scope: 2,
                        value: b(0x40 + i, 64),
                    })
                    .collect(),
                user_metadata: vec![MetadataEntry {
                    name: b(0x6B, 16),
                    value: b(0x76, 2032),
                }],
                system_metadata: vec![MetadataEntry {
                    name: b"x-sys".to_vec(),
                    value: b(0x73, 2043),
                }],
                provider_attachment: attachment_max(),
                ..version_object()
            },
        ),
        "object-version-with-attachment" => expect_ok(
            f,
            &ObjectVersion {
                provider_attachment: attachment(7, b(0xA5, 16)),
                ..version_object()
            },
        ),
        // R19 (0.24): field 21 present (32 bytes) between fields 19 and 64
        "object-version-payload-sha256" => expect_ok(
            f,
            &ObjectVersion {
                payload_sha256: payload_sha(),
                provider_attachment: attachment(7, b(0xA5, 16)),
                ..version_object()
            },
        ),
        // R5 (0.20): an absent field 64 was refused before 0.20 and is the zero-plugin state now
        "version-protection-absent" => expect_ok(f, &version_object()),
        // S3.5 slice 2: field 24 present (16 bytes) between fields 21 and 64
        "object-version-lineage" => expect_ok(
            f,
            &ObjectVersion {
                payload_sha256: payload_sha(),
                lineage_ref: b(0x47, 16),
                provider_attachment: attachment(7, b(0xA5, 16)),
                ..version_object()
            },
        ),
        "object-version-order" => expect_ok(
            f,
            &ObjectVersionOrder {
                generation: b(0x61, 16),
                kind: 1,
            },
        ),
        "publication-marker-committed" => expect_ok(f, &marker()),
        "publication-marker-abandoned" => expect_ok(
            f,
            &PublicationMarker {
                outcome: 2,
                ..marker()
            },
        ),
        "policy-stripe" => expect_ok(
            f,
            &PolicyStripe {
                policy_generation: 5,
            },
        ),
        "release-row-released" => expect_ok(f, &release()),
        "release-row-negative-time" => expect_ok(
            f,
            &VersionReleaseRow {
                release_state: 2,
                changed_at_ns: -5,
                ..release()
            },
        ),
        other => panic!("ok fixture {other} has no expected value in this test"),
    }
}

fn refused<B: Body + std::fmt::Debug>(f: &Fixture) {
    match decode_body::<B>(&f.bytes) {
        Err(MdCodecError::ValueMalformed(_)) => {}
        other => panic!("{}: expected MD_VALUE_MALFORMED, got {other:?}", f.name),
    }
}

fn negative(f: &Fixture) {
    match f.message.as_str() {
        "ObjectHead" => refused::<ObjectHead>(f),
        "ObjectVersion" => refused::<ObjectVersion>(f),
        "ObjectVersionOrder" => refused::<ObjectVersionOrder>(f),
        "PublicationMarker" => refused::<PublicationMarker>(f),
        "PolicyStripe" => refused::<PolicyStripe>(f),
        "VersionReleaseRow" => refused::<VersionReleaseRow>(f),
        m => panic!("unknown message {m}"),
    }
}

#[test]
fn ct_md_04_publication_bodies_golden() {
    let fx = load();
    let (ok, bad): (Vec<_>, Vec<_>) = fx.iter().partition(|f| f.ok);
    assert_eq!(
        (ok.len(), bad.len()),
        // 0.24 adds the payload_sha256 fixtures (R19); 0.22 adds version-user-metadata-empty-name (R3); S3.5 slice 2
        // adds object-version-lineage and four lineage_ref refusals
        (16, 52),
        "fixture set changed: update both sides"
    );
    ok.iter().for_each(|f| positive(f));
    bad.iter().for_each(|f| negative(f));
    // every message appears among the positives
    for m in [
        "ObjectHead",
        "ObjectVersion",
        "ObjectVersionOrder",
        "PublicationMarker",
        "PolicyStripe",
        "VersionReleaseRow",
    ] {
        assert!(ok.iter().any(|f| f.message == m), "{m} has no ok fixture");
    }
}

#[test]
fn writers_are_held_to_the_reader_rules() {
    // PRESERVE: a valid body encodes, with field 64 absent and with one attachment of each extreme size.
    assert!(encode_body(&version_object()).is_ok());
    for att in [attachment(1, vec![0x42]), attachment_max()] {
        assert!(
            encode_body(&ObjectVersion {
                provider_attachment: att,
                ..version_object()
            })
            .is_ok()
        );
    }
    // DENY: each body a reader refuses, a writer refuses too.
    let mut trailing = attachment(7, b(0xA5, 16));
    trailing.push(0);
    let mut schema_0 = attachment(7, b(0xA5, 16));
    schema_0[68..70].copy_from_slice(&[0, 0]);
    let cases: Vec<ObjectVersion> = vec![
        // R5 (0.20): filler is not an attachment ("no provider" is absence)
        ObjectVersion {
            provider_attachment: b(0xA5, 4),
            ..version_object()
        },
        ObjectVersion {
            provider_attachment: trailing,
            ..version_object()
        },
        ObjectVersion {
            provider_attachment: schema_0,
            ..version_object()
        },
        ObjectVersion {
            kind: 0,
            ..version_object()
        },
        ObjectVersion {
            manifest_root: None,
            ..version_object()
        },
        ObjectVersion {
            owner_principal: vec![0; 16],
            ..version_object()
        },
        // R3 (0.22): a user-metadata name is 1..=2,048 bytes, so a writer never stores what ResolveRead refuses
        ObjectVersion {
            user_metadata: vec![MetadataEntry {
                name: vec![],
                value: b"v".to_vec(),
            }],
            ..version_object()
        },
    ];
    for v in cases {
        assert!(matches!(
            encode_body(&v),
            Err(MdCodecError::ValueMalformed(_))
        ));
    }
    // q87 MP2 field 23 ALLOW: a manifest version linked to its upload round-trips, and its link reads back exactly
    let linked = ObjectVersion {
        upload_id: b(0x5C, 16),
        ..version_object()
    };
    let bytes = encode_body(&linked).unwrap();
    let back: ObjectVersion = decode_body(&bytes).unwrap();
    assert_eq!(back.upload_link(), Some([0x5C; 16]));
    assert_eq!(version_object().upload_link(), None);
    // (the inline body of the third DENY is valid without its link, so the link alone is what it refuses)
    assert!(
        encode_body(&ObjectVersion {
            manifest_root: None,
            inline_payload: b(0x11, 5),
            logical_length: 5,
            payload_sha256: b(0x22, 32),
            ..version_object()
        })
        .is_ok()
    );
    // DENY: a short, zero or root-less link is refused by the writer and the reader alike
    for v in [
        ObjectVersion {
            upload_id: b(0x5C, 15),
            ..version_object()
        },
        ObjectVersion {
            upload_id: vec![0; 16],
            ..version_object()
        },
        ObjectVersion {
            upload_id: b(0x5C, 16),
            manifest_root: None,
            inline_payload: b(0x11, 5),
            logical_length: 5,
            payload_sha256: b(0x22, 32),
            ..version_object()
        },
    ] {
        assert!(matches!(
            encode_body(&v),
            Err(MdCodecError::ValueMalformed(_))
        ));
    }
    assert!(encode_body(&PolicyStripe::default()).is_err());
    assert!(
        encode_body(&VersionReleaseRow {
            required_receipts: vec![vec![1; 16]],
            ..release()
        })
        .is_err()
    );
}

/// The bytes of the publication-bodies fixture `name`, as the oracle laid them.
fn fixture(name: &str) -> Vec<u8> {
    load()
        .into_iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("no fixture {name}"))
        .bytes
}

/// S3.5 slice 2: an ObjectVersion value of `body` under a namespace ObjectVersion key, with `caps` in its header.
fn version_value(body: &[u8], caps: Vec<u16>) -> (nv_stx_metadata::key::KeyHeader, Vec<u8>) {
    use nv_stx_metadata::key::{DomainClass, KeyBuf, read_header};
    use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
    let (t, n) = ([0x31; 16], [0x32; 16]);
    let kb = KeyBuf::namespace(&t, &n, 0x11).unwrap();
    let kh = read_header(kb.as_bytes()).unwrap().0;
    let h = ValueHeader {
        domain: DomainClass::Namespace,
        family: 0x11,
        protection: ValueProtection::None,
        schema_id: 0x0302,
        schema_version: 1,
        flags: 0,
        owner_tenant: t,
        owner_namespace: n,
        record_revision: 1,
        required_caps: caps,
        ext: vec![],
    };
    (kh, encode_value(&kh, &h, body).unwrap())
}

/// S3.5 slice 2 (SEAM-03 INV-MD-38/39): ObjectVersion field 24 `lineage_ref`.
/// - Codec: absent or one non-zero 16-byte id on an object; the writer refuses what the reader refuses (the golden
///   refusals are the fixtures), and `lineage()` never turns absence into an id.
/// - Capability: `required_caps` is `md.lineage` (0x0005) exactly when the field is present.
/// - Golden (ordinary version unchanged): the oracle's ordinary body is byte-identical to before (the fixture is
///   unchanged by this slice, `md_bodies.py --check`), its required caps are none, and its value header carries a zero
///   capability count, laid by hand from §3.5: magic 2, version 1, domain 1, family 1, protection 1, schema_id 2,
///   schema_version 2, flags 2, tenant 16, namespace 16, revision 8 (52 bytes), then the u16 count at 52..54, ext_len
///   at 54..58, body_len at 58..62, then the body.
/// - DENY (INV-MD-39): a reader that does not know `md.lineage` refuses a lineage version's value
///   (`MD_UNKNOWN_REQUIRED_CAPABILITY`), never stripping it; a reader that knows it reads it.
#[test]
fn s35_lineage_ref_codec_capability_and_ordinary_header() {
    use nv_stx_metadata::authority::Record;
    use nv_stx_metadata::records::binding_settings::{BINDING_SETTINGS_CAP, LINEAGE_CAP};
    use nv_stx_metadata::records::publication::lineage_field_present;
    use nv_stx_metadata::value::decode_value;
    // codec ALLOW: present on an inline object too, read back typed
    let derived = ObjectVersion {
        lineage_ref: b(0x47, 16),
        ..version_object()
    };
    let back: ObjectVersion = decode_body(&encode_body(&derived).unwrap()).unwrap();
    assert_eq!(back.lineage().map(|a| *a.as_bytes()), Some([0x47; 16]));
    assert_eq!(version_object().lineage(), None);
    // codec DENY: short, zero, on a delete marker
    for v in [
        ObjectVersion {
            lineage_ref: b(0x47, 15),
            ..version_object()
        },
        ObjectVersion {
            lineage_ref: vec![0; 16],
            ..version_object()
        },
        ObjectVersion {
            lineage_ref: b(0x47, 16),
            kind: 2,
            manifest_root: None,
            logical_length: 0,
            etag: vec![],
            checksums: vec![],
            content_type: vec![],
            user_metadata: vec![],
            ..version_object()
        },
    ] {
        assert!(matches!(
            encode_body(&v),
            Err(MdCodecError::ValueMalformed(_))
        ));
    }
    // capability: the field and the code go together
    assert_eq!(LINEAGE_CAP, 0x0005);
    assert!(Record::required_caps(&version_object()).is_empty());
    assert_eq!(Record::required_caps(&derived), vec![LINEAGE_CAP]);
    // the raw-field walk agrees with the decode, on the oracle's bytes
    let ordinary = fixture("object-version-object");
    let lineage = fixture("object-version-lineage");
    assert!(!lineage_field_present(&ordinary).unwrap());
    assert!(lineage_field_present(&lineage).unwrap());
    assert!(lineage_field_present(&ordinary[..ordinary.len() - 1]).is_err());
    // golden: the ordinary body and header, by hand
    let (kh, v) = version_value(&ordinary, Record::required_caps(&version_object()));
    assert_eq!(&v[..2], b"MD");
    assert_eq!(&v[52..54], &[0, 0], "no required capability");
    assert_eq!(&v[54..58], &[0, 0, 0, 0], "no ext");
    assert_eq!(
        &v[58..62],
        &u32::try_from(ordinary.len()).unwrap().to_be_bytes()
    );
    assert_eq!(&v[62..62 + ordinary.len()], ordinary.as_slice());
    assert_eq!(v.len(), 62 + ordinary.len() + 4, "then only the CRC");
    // a reader of the baseline set reads the ordinary version
    assert!(decode_value(&kh, &v, &[BINDING_SETTINGS_CAP]).is_ok());
    // DENY: a reader that predates md.lineage refuses the lineage version, naming the capability
    let derived_back: ObjectVersion = decode_body(&lineage).unwrap();
    let (kh, v) = version_value(&lineage, Record::required_caps(&derived_back));
    assert_eq!(&v[52..56], &[0, 1, 0x00, 0x05], "count 1, then md.lineage");
    assert!(matches!(
        decode_value(&kh, &v, &[BINDING_SETTINGS_CAP]),
        Err(MdCodecError::UnknownRequiredCapability(0x0005))
    ));
    assert!(matches!(
        decode_value(&kh, &v, &[]),
        Err(MdCodecError::UnknownRequiredCapability(0x0005))
    ));
    // ALLOW: a reader that knows it reads it
    assert!(decode_value(&kh, &v, &[BINDING_SETTINGS_CAP, LINEAGE_CAP]).is_ok());
}

/// R19 (SEAM-03 0.24): `payload_sha256` is absent (`None`, never zeros) or exactly 32 bytes, on an object only.
#[test]
fn ct_md_04_payload_sha256_absent_is_none_and_other_lengths_are_refused() {
    let fx = load();
    let body = |name: &str| fx.iter().find(|f| f.name == name).unwrap().bytes.clone();
    // PRESERVE: absent decodes as None, not as 32 zero bytes; present decodes to exactly the stored digest
    let absent: ObjectVersion = decode_body(&body("object-version-object")).unwrap();
    assert!(absent.payload_sha256.is_empty());
    assert_eq!(absent.payload_digest(), None);
    let present: ObjectVersion = decode_body(&body("object-version-payload-sha256")).unwrap();
    let want: [u8; 32] = payload_sha().try_into().unwrap();
    assert_eq!(present.payload_digest(), Some(want));
    // DENY (reader): 31 and 33 bytes, an explicit empty field and a delete marker carrying it
    for name in [
        "version-payload-sha256-31",
        "version-payload-sha256-33",
        "version-payload-sha256-empty",
        "version-payload-sha256-on-delete-marker",
    ] {
        assert!(
            matches!(
                decode_body::<ObjectVersion>(&body(name)),
                Err(MdCodecError::ValueMalformed(_))
            ),
            "{name}"
        );
    }
    // DENY (writer): a writer never stores what the reader refuses
    let dm = ObjectVersion {
        kind: 2,
        manifest_root: None,
        payload_sha256: payload_sha(),
        ..version_object()
    };
    for v in [
        ObjectVersion {
            payload_sha256: b(0x80, 31),
            ..version_object()
        },
        ObjectVersion {
            payload_sha256: b(0x80, 33),
            ..version_object()
        },
        ObjectVersion {
            payload_sha256: b(0x80, 1),
            ..version_object()
        },
        dm,
    ] {
        assert!(matches!(
            encode_body(&v),
            Err(MdCodecError::ValueMalformed(_))
        ));
    }
    // a body built in memory with a wrong length is never read as a truncated or padded digest
    let unchecked = ObjectVersion {
        payload_sha256: b(0x80, 31),
        ..version_object()
    };
    assert_eq!(unchecked.payload_digest(), None);
    // PRESERVE (writer): 32 bytes on an object encode
    assert!(
        encode_body(&ObjectVersion {
            payload_sha256: payload_sha(),
            ..version_object()
        })
        .is_ok()
    );
}

/// B4: ObjectVersion field 22 `inline_payload` is the whole object (1..=128 KiB, `logical_length` bytes) of a kind
/// Object with no manifest and a recorded digest; ObjectHead field 9 `payload_inline` says so with no manifest.
#[test]
fn ct_md_04_inline_payload_is_the_whole_object_with_no_manifest() {
    let inline = |n: usize| ObjectVersion {
        logical_length: n as u64,
        manifest_root: None,
        inline_payload: b(0x5C, n),
        payload_sha256: payload_sha(),
        ..version_object()
    };
    // PRESERVE: encodes, and decodes to the same bytes, read through `inline()`
    for n in [1, 64 * 1024, INLINE_PAYLOAD_MAX] {
        let v = inline(n);
        let back: ObjectVersion = decode_body(&encode_body(&v).unwrap()).unwrap();
        assert_eq!(back.inline(), Some(b(0x5C, n).as_slice()), "{n}");
    }
    assert_eq!(version_object().inline(), None);
    // DENY (writer, and so the reader): every broken coupling
    let cases = [
        (
            "with a manifest",
            ObjectVersion {
                manifest_root: Some(manifest()),
                ..inline(10)
            },
        ),
        (
            "length not logical_length",
            ObjectVersion {
                logical_length: 11,
                ..inline(10)
            },
        ),
        ("above 128 KiB", inline(INLINE_PAYLOAD_MAX + 1)),
        (
            "without payload_sha256",
            ObjectVersion {
                payload_sha256: vec![],
                ..inline(10)
            },
        ),
        (
            "on a delete marker",
            ObjectVersion {
                kind: 2,
                payload_sha256: vec![],
                ..inline(10)
            },
        ),
        (
            "an object with neither",
            ObjectVersion {
                manifest_root: None,
                ..version_object()
            },
        ),
    ];
    for (name, v) in cases {
        assert!(
            matches!(encode_body(&v), Err(MdCodecError::ValueMalformed(_))),
            "{name}"
        );
    }
    // the head: inline means no manifest; a manifest means not inline; a delete marker is never inline
    let head_inline = ObjectHead {
        manifest_root: None,
        payload_inline: true,
        ..head_object()
    };
    assert!(encode_body(&head_inline).is_ok());
    for (name, h) in [
        (
            "inline with a manifest",
            ObjectHead {
                payload_inline: true,
                ..head_object()
            },
        ),
        (
            "neither",
            ObjectHead {
                manifest_root: None,
                ..head_object()
            },
        ),
        (
            "inline delete marker",
            ObjectHead {
                current_kind: 2,
                ..head_inline.clone()
            },
        ),
    ] {
        assert!(
            matches!(encode_body(&h), Err(MdCodecError::ValueMalformed(_))),
            "{name}"
        );
    }
}

#[test]
fn head_revision_must_equal_the_header_revision() {
    let bytes = encode_body(&head_object()).unwrap();
    assert_eq!(decode_object_head(&bytes, 9).unwrap(), head_object());
    assert!(matches!(
        decode_object_head(&bytes, 8),
        Err(MdCodecError::ValueMalformed(_))
    ));
}

#[test]
fn release_row_state_maps_through_the_one_mapping() {
    assert_eq!(release().state().unwrap(), ReleaseState::Released);
    for (code, s) in [
        (2, ReleaseState::Pending),
        (3, ReleaseState::Denied),
        (4, ReleaseState::Indeterminate),
        (5, ReleaseState::Error),
        (6, ReleaseState::Expired),
    ] {
        let r = VersionReleaseRow {
            release_state: code,
            ..release()
        };
        assert_eq!(r.state().unwrap(), s);
    }
    for code in [0, 7, -1] {
        let r = VersionReleaseRow {
            release_state: code,
            ..release()
        };
        assert!(r.state().is_err());
    }
}

#[test]
fn schema_ids_match_the_generated_registry() {
    // D2b: the second, independent check of the registry (the first is md_registry.py at generation).
    let text = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/records/md/key-layout.v1.toml"),
    )
    .unwrap();
    let v: toml::Table = text.parse().unwrap();
    let mut listed = Vec::new();
    for f in v["family"].as_array().unwrap() {
        let t = f.as_table().unwrap();
        for s in t["schemas"].as_array().unwrap() {
            let s = s.as_table().unwrap();
            listed.push((
                t["domain"].as_str().unwrap().to_string(),
                u8::try_from(t["tag"].as_integer().unwrap()).unwrap(),
                u16::try_from(s["id"].as_integer().unwrap()).unwrap(),
                u16::try_from(s["version"].as_integer().unwrap()).unwrap(),
                s["message"].as_str().unwrap().to_string(),
            ));
        }
    }
    let ns = |tag: u8, id: u16, m: &str| ("namespace".to_string(), tag, id, 1u16, m.to_string());
    let dep = |tag: u8, id: u16, m: &str| ("deployment".to_string(), tag, id, 1u16, m.to_string());
    let want = vec![
        // 0.16: the ReadPolicyState read set (policy-state.v1.proto, R13-R16)
        ns(0x02, 0x0308, "BucketNameEntry"),
        ns(0x03, 0x0309, "BucketRecord"),
        ns(0x05, PolicyStripe::SCHEMA_ID, "PolicyStripe"),
        // S1.14 task 3 (#993): the principal mirror row's body
        ns(
            0x05,
            nv_stx_metadata::records::principal_mirror::PRINCIPAL_MIRROR_SCHEMA_ID,
            "PrincipalMirror",
        ),
        ns(0x06, 0x030A, "PolicyDocument"),
        // 0.21: the S3Credential body (s3-credential.v1.proto, R17)
        ns(0x08, 0x030C, "S3CredentialBody"),
        ns(0x10, ObjectHead::SCHEMA_ID, "ObjectHead"),
        ns(0x11, ObjectVersion::SCHEMA_ID, "ObjectVersion"),
        ns(0x16, PublicationMarker::SCHEMA_ID, "PublicationMarker"),
        ns(0x19, ObjectVersionOrder::SCHEMA_ID, "ObjectVersionOrder"),
        // #1140 R20: the ReadLease body (CP-019's `read_lease::READ_LEASE_SCHEMA_ID`, which this crate cannot link)
        ns(0x1A, 0x0313, "ReadLease"),
        // 0.13: the inline ManifestPage (SEAM-04's page body, verbatim) and RecordDirectory
        ns(0x20, 0x0401, "SEAM-04 page body"),
        ns(0x22, 0x0307, "RecordDirectoryEntry"),
        // the multipart pilot (#755): its code constants, so a body allocated in code but missing here fails
        ns(
            0x30,
            nv_stx_metadata::records::multipart::MULTIPART_UPLOAD_SCHEMA_ID,
            "MultipartUpload",
        ),
        ns(
            0x31,
            nv_stx_metadata::records::multipart::MULTIPART_PART_SCHEMA_ID,
            "MultipartPart",
        ),
        // S4.7 S1 (SEAM-03 owner's ruling of 14 November 2026, item 1): the NamespaceRoleBinding body
        // (role-binding.v1.proto), from its code constant
        ns(
            0x43,
            nv_stx_metadata::records::role_binding::NAMESPACE_ROLE_BINDING_SCHEMA_ID,
            "NamespaceRoleBinding",
        ),
        // the DestinationGrant body (the document's row since #1803/#1832; the registry regenerated with it)
        ns(
            0x44,
            nv_stx_metadata::records::destination_grant::DESTINATION_GRANT_SCHEMA_ID,
            "DestinationGrant",
        ),
        ns(0x45, 0x030B, "S3CredentialById"),
        // WP-D0-11 (e): the outbox bodies (outbox.v1.proto)
        ns(0x70, 0x030F, "OutboxEvent"),
        ns(0x71, 0x0310, "OutboxPartitionHead"),
        // WP-D0-11 (e) slice 2: the audit-sealer's cursor (outbox.v1.proto) and the R1 batch (SEAM-18's body, verbatim)
        ns(0x72, 0x0311, "OutboxConsumer"),
        // WP-D1-07 task 3 (R22, R23): the PluginBinding bodies (plugin-binding.v1.proto; no Rust codec yet)
        ns(0x80, 0x0318, "PluginBinding"),
        ns(0x80, 0x0319, "BindingSetHead"),
        ns(0x81, VersionReleaseRow::SCHEMA_ID, "VersionReleaseRow"),
        // the Job and JobQueueIndex bodies (job.v1.proto; the document's rows since #1803/#1832)
        ns(0x82, nv_stx_metadata::records::job::JOB_SCHEMA_ID, "Job"),
        ns(
            0x83,
            nv_stx_metadata::records::job::JOB_QUEUE_ENTRY_SCHEMA_ID,
            "JobQueueEntry",
        ),
        // S85 (nv-stx5's ruling of 19 November 2026): the BindingState value body (binding-state.v1.proto), from its
        // code constant
        ns(
            0x85,
            nv_stx_metadata::records::binding_state::BINDING_STATE_SCHEMA_ID,
            "BindingStateValue",
        ),
        // #1655 slice 5, 0x0323 since #1766: the JobIdempotencyIndex entry body (job.v1.proto)
        ns(
            0x86,
            nv_stx_metadata::records::job::JOB_IDEMPOTENCY_ENTRY_SCHEMA_ID,
            "JobIdempotencyEntry",
        ),
        ns(0x90, 0x1201, "AuditBatch"),
        // S4.10a (nv-stx's SEAM-02/SEAM-03 ruling of 22 November 2026, Q1): the BucketEncryptionProfile body, SEAM-02's
        // DM-CBE bytes verbatim under SEAM-02's high byte, from its code constant
        ns(
            0xC1,
            nv_stx_metadata::records::bucket_encryption_profile::BUCKET_ENCRYPTION_PROFILE_SCHEMA_ID,
            "BucketEncryptionProfile",
        ),
        // S4.10b2-1 (nv-stx's SEAM-03 ruling of 22 November 2026, Q1): the namespace SecurityDomainRegistration body
        // (security-domain-registration.v1.proto), from its code constant; after 0xC1, in its key-layout row's sorted
        // place
        ns(
            0xC3,
            nv_stx_metadata::records::security_domain_registration::SECURITY_DOMAIN_REGISTRATION_SCHEMA_ID,
            "SecurityDomainRegistration",
        ),
        // q192 G5 PR3 part A: the infrastructure Pool body (pool.v1.proto), from its code constant
        (
            "infrastructure".to_string(),
            0x08,
            nv_stx_metadata::records::pool::POOL_RECORD_SCHEMA_ID,
            1u16,
            "PoolRecord".to_string(),
        ),
        // S5.8 slice 1 (SEAM-03 owner's ruling of 15 November 2026, item 1): the infrastructure IngressGroup body
        // (schemas/records/ingress-group.v1.proto), from its code constant
        (
            "infrastructure".to_string(),
            0x0B,
            nv_stx_metadata::records::ingress_group::INGRESS_GROUP_SCHEMA_ID,
            1u16,
            "IngressGroup".to_string(),
        ),
        // S4.21 5a: the infrastructure assignment bodies (service-assignment.v1.proto, telemetry-assignment.v1.proto),
        // from their code constants
        (
            "infrastructure".to_string(),
            0x0E,
            nv_stx_metadata::records::service_assignment::SERVICE_ASSIGNMENT_SCHEMA_ID,
            1u16,
            "ServiceAssignment".to_string(),
        ),
        (
            "infrastructure".to_string(),
            0x11,
            nv_stx_metadata::records::telemetry_assignment::TELEMETRY_ASSIGNMENT_SCHEMA_ID,
            1u16,
            "TelemetryAssignment".to_string(),
        ),
        // OQ-D0-17 (B) slices 2-4 docs: the infrastructure MetaRollLease body (meta-roll-lease.v1.proto), registered
        // once §3.4.5/§3.6.11 carry its row, from its code constant
        (
            "infrastructure".to_string(),
            0x25,
            nv_stx_metadata::records::meta_roll_lease::META_ROLL_LEASE_SCHEMA_ID,
            1u16,
            "MetaRollLease".to_string(),
        ),
        // S4.7 S1: the administrative RoleBinding body (role-binding.v1.proto), from its code constant
        (
            "administrative".to_string(),
            0x06,
            nv_stx_metadata::records::role_binding::ROLE_BINDING_SCHEMA_ID,
            1u16,
            "RoleBinding".to_string(),
        ),
        // #1284: the deployment-domain GC coordination bodies (deployment-gc.v1.proto)
        dep(0x02, 0x0314, "SafePoint"),
        dep(0x03, 0x0315, "RegistrationEpoch"),
        dep(0x04, 0x0316, "GcCoordinatorLease"),
        dep(0x05, 0x0317, "ProtectedTimestampLease"),
        // S4.20 P1b-1: SEAM-25's intake ledger bodies (schemas/records/bil/*.v1.proto; OD-BIL-12 0x19xx). This crate
        // has no nv-stx-billing edge, so the values are written out here: an independent oracle for its constants
        (
            "administrative".to_string(),
            0x14,
            0x1901,
            1u16,
            "IntakeCursor".to_string(),
        ),
        (
            "administrative".to_string(),
            0x15,
            0x1902,
            1u16,
            "UsageBatch".to_string(),
        ),
        (
            "administrative".to_string(),
            0x16,
            0x1903,
            1u16,
            "IntervalUsage".to_string(),
        ),
        // S4.20 P2-2: the interval closure bodies, written out for the same reason
        (
            "administrative".to_string(),
            0x17,
            0x1905,
            1u16,
            "IntervalStatus".to_string(),
        ),
        (
            "administrative".to_string(),
            0x18,
            0x1906,
            1u16,
            "LevelCarry".to_string(),
        ),
        (
            "administrative".to_string(),
            0x1A,
            0x1904,
            1u16,
            "GapRecord".to_string(),
        ),
        // S4.20 P2-5: the late-evidence correction body
        (
            "administrative".to_string(),
            0x1B,
            0x1907,
            1u16,
            "UsageCorrection".to_string(),
        ),
        // S4.20 P3 prerequisite: the Invoice and BillingSystem bodies
        (
            "administrative".to_string(),
            0x1C,
            0x1908,
            1u16,
            "Invoice".to_string(),
        ),
        // S4.20 P4b1: the InvoiceInputPage body (a finalization's pages)
        (
            "administrative".to_string(),
            0x1D,
            0x190B,
            1u16,
            "InvoiceInputPage".to_string(),
        ),
        // S4.20 P4a: the BillingDocument body (credit notes and payment records)
        (
            "administrative".to_string(),
            0x1E,
            0x190A,
            1u16,
            "BillingDocument".to_string(),
        ),
        (
            "administrative".to_string(),
            0x1F,
            0x1909,
            1u16,
            "BillingSystem".to_string(),
        ),
    ];
    assert_eq!(listed, want);
    let mut ids: Vec<u16> = listed.iter().map(|r| r.2).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), listed.len(), "duplicate schema_id");
    // §3.5: an MD body's high byte is 0x03; only the verbatim SEAM-04 bodies (0x20, 0x25) carry 0x04, and only the
    // verbatim SEAM-18 AuditBatch (0x90) carries 0x12, and only the SEAM-14 role bindings (0x06, 0x43) carry 0x0E (the
    // seam owning the body's logical schema; the SEAM-03 owner nv-stx5's allocation of 14 November 2026)
    for r in &listed {
        let ok = r.2 >> 8 == 0x03
            || (r.2 >> 8 == 0x04 && matches!(r.1, 0x20 | 0x25))
            || (r.2 >> 8 == 0x12 && r.1 == 0x90)
            || (r.2 >> 8 == 0x0E && matches!(r.1, 0x06 | 0x43))
            // S4.20 P1b-1, P2-2, P2-5, P3 prerequisite, P4a, P4b1: SEAM-25's ledger families carry SEAM-25's 0x19
            || (r.2 >> 8 == 0x19
                && r.0 == "administrative"
                && matches!(
                    r.1,
                    0x14 | 0x15 | 0x16 | 0x17 | 0x18 | 0x1A | 0x1B | 0x1C | 0x1D | 0x1E | 0x1F
                ))
            || (r.2 >> 8 == 0x02 && r.0 == "namespace" && r.1 == 0xC1);
        assert!(ok, "schema_id 0x{:04X} for family 0x{:02X}", r.2, r.1);
    }
}

// ---- S3.3 (WP-D2-03): R6, required_receipts are strict SEAM-16 ReceiptRef v1 entries (OD-EXT-02 default (a)) ----

/// A ref to receipt `[r; 16]` by binding `[0xB1; 16]` on hook 0x0006, with `evidence` and an expiry.
fn rref(r: u8, evidence: EvidenceState) -> ReceiptRef {
    ReceiptRef {
        receipt: ReceiptId::from_bytes([r; 16]).unwrap(),
        binding: BindingId::from_bytes([0xB1; 16]).unwrap(),
        hook: 0x0006,
        evidence,
        expires_at_ms: Some(1_793_664_000_000),
    }
}

/// A Released row at generation 4 carrying `refs` in the given order.
fn with_refs(refs: &[ReceiptRef]) -> VersionReleaseRow {
    VersionReleaseRow {
        required_receipts: refs.iter().map(ReceiptRef::to_bytes).collect(),
        ..release()
    }
}

/// Refused by the writer (`encode_body`) and by the reader (`decode_body` of the same bytes laid without the check).
fn refused_both_ways(r: &VersionReleaseRow) {
    assert!(
        matches!(encode_body(r), Err(MdCodecError::ValueMalformed(_))),
        "writer accepted {r:?}"
    );
    assert!(
        matches!(
            decode_body::<VersionReleaseRow>(&r.encode_to_vec()),
            Err(MdCodecError::ValueMalformed(_))
        ),
        "reader accepted {r:?}"
    );
}

// PRESERVE: a row with refs round-trips through the writer and the reader, and receipt_refs() reads them back; the
// empty set (every ungated publication) is still accepted
#[test]
fn release_row_with_receipt_refs_round_trips() {
    let refs = [
        rref(1, EvidenceState::Clean),
        ReceiptRef {
            expires_at_ms: None,
            ..rref(2, EvidenceState::Clean)
        },
    ];
    let row = with_refs(&refs);
    let bytes = encode_body(&row).unwrap();
    let back: VersionReleaseRow = decode_body(&bytes).unwrap();
    assert_eq!(back, row);
    assert_eq!(back.receipt_refs().unwrap(), refs.to_vec());
    let empty = VersionReleaseRow {
        binding_set_generation: 0,
        ..release()
    };
    assert_eq!(
        decode_body::<VersionReleaseRow>(&encode_body(&empty).unwrap()).unwrap(),
        empty
    );
    assert_eq!(empty.receipt_refs().unwrap(), vec![]);
}

// DENY: a malformed entry refuses the whole row on both paths, and receipt_refs() returns the error, never the good
// entries before it
#[test]
fn deny_release_row_with_a_bad_ref_entry() {
    let good = rref(1, EvidenceState::Clean).to_bytes();
    let mut bad_version = rref(2, EvidenceState::Clean).to_bytes();
    bad_version[0] = 0x02;
    let mut evidence_0 = rref(2, EvidenceState::Clean).to_bytes();
    evidence_0[39] = 0;
    let mut wrong_kind = rref(2, EvidenceState::Clean).to_bytes();
    wrong_kind[1..3].copy_from_slice(&0x0043u16.to_be_bytes());
    for bad in [
        good[..48].to_vec(),
        [good.clone(), vec![0]].concat(),
        bad_version,
        evidence_0,
        wrong_kind,
        b(0x52, 16),
    ] {
        let row = VersionReleaseRow {
            required_receipts: vec![good.clone(), bad],
            ..release()
        };
        refused_both_ways(&row);
        assert!(matches!(
            row.receipt_refs(),
            Err(MdCodecError::ValueMalformed(_))
        ));
    }
}

// DENY: a duplicate receipt ID and an unsorted set are refused (one canonical order: ascending receipt ID bytes)
#[test]
fn deny_release_row_with_a_duplicate_or_unsorted_set() {
    refused_both_ways(&with_refs(&[
        rref(1, EvidenceState::Clean),
        rref(1, EvidenceState::Clean),
    ]));
    refused_both_ways(&with_refs(&[
        rref(2, EvidenceState::Clean),
        rref(1, EvidenceState::Clean),
    ]));
    // PRESERVE: the same two refs in ascending order are accepted
    assert!(
        encode_body(&with_refs(&[
            rref(1, EvidenceState::Clean),
            rref(2, EvidenceState::Clean)
        ]))
        .is_ok()
    );
}

// DENY: 33 entries; PRESERVE: 32
#[test]
fn deny_release_row_with_33_refs() {
    let refs: Vec<_> = (1..=33).map(|r| rref(r, EvidenceState::Clean)).collect();
    refused_both_ways(&with_refs(&refs));
    assert!(encode_body(&with_refs(&refs[..32])).is_ok());
}

// DENY: refs without a binding-set generation
#[test]
fn deny_release_row_with_refs_at_generation_0() {
    refused_both_ways(&VersionReleaseRow {
        binding_set_generation: 0,
        ..with_refs(&[rref(1, EvidenceState::Clean)])
    });
}

// DENY: Released while a counted receipt is not Clean (each non-Clean evidence state)
#[test]
fn deny_released_with_a_non_clean_ref() {
    for e in [
        EvidenceState::Pending,
        EvidenceState::Malicious,
        EvidenceState::Indeterminate,
        EvidenceState::Error,
        EvidenceState::Expired,
    ] {
        refused_both_ways(&with_refs(&[rref(1, EvidenceState::Clean), rref(2, e)]));
        // PRESERVE: the same refs under a non-Released state (here Denied) are accepted
        assert!(
            encode_body(&VersionReleaseRow {
                release_state: 3,
                ..with_refs(&[rref(1, EvidenceState::Clean), rref(2, e)])
            })
            .is_ok()
        );
    }
}

// ALLOW: Released with every ref Clean passes check
#[test]
fn allow_released_with_every_ref_clean() {
    let row = with_refs(&[rref(1, EvidenceState::Clean), rref(2, EvidenceState::Clean)]);
    assert!(row.check().is_ok());
    assert!(encode_body(&row).is_ok());
}

// Bound: 32 entries at the maximum entry length (expiry present), with every other field at its longest varint, fit
// the family-0x81 value bound in a full MD value (§3.5 header and CRC included)
#[test]
fn the_32_ref_max_release_row_fits_the_value_bound() {
    use nv_stx_metadata::key::{DomainClass, KeyBuf, read_header};
    use nv_stx_metadata::value::{
        MAX_VALUE_LEN, ValueHeader, ValueProtection, encode_value, max_value_len,
    };
    let refs: Vec<_> = (1..=32)
        .map(|r| ReceiptRef {
            expires_at_ms: Some(u64::MAX),
            ..rref(r, EvidenceState::Clean)
        })
        .collect();
    assert!(refs.iter().all(|r| r.to_bytes().len() == 49));
    let row = VersionReleaseRow {
        release_state: 1,
        required_receipts: refs.iter().map(ReceiptRef::to_bytes).collect(),
        binding_set_generation: u64::MAX,
        changed_at_ns: i64::MIN,
    };
    let body = encode_body(&row).unwrap();
    // 32 x (tag 1 + length 1 + 49) + state 2 + generation 11 + changed_at_ns 11
    assert_eq!(body.len(), 1_656);
    let (t, n) = ([0x11; 16], [0x22; 16]);
    let key = read_header(KeyBuf::namespace(&t, &n, 0x81).unwrap().as_bytes())
        .unwrap()
        .0;
    let value = encode_value(
        &key,
        &ValueHeader {
            domain: DomainClass::Namespace,
            family: 0x81,
            protection: ValueProtection::None,
            schema_id: VersionReleaseRow::SCHEMA_ID,
            schema_version: 1,
            flags: 0,
            owner_tenant: t,
            owner_namespace: n,
            record_revision: u64::MAX,
            required_caps: vec![],
            ext: vec![],
        },
        &body,
    )
    .unwrap();
    // fixed header 54 + ext length 4 + body length 4 + body + CRC 4
    assert_eq!(value.len(), 1_722);
    assert_eq!(max_value_len(&key), MAX_VALUE_LEN);
    assert!(value.len() <= MAX_VALUE_LEN);
}

/// The ObjectHead of a binary from before S6.23 (fields 1-9, no `cleared_at_tso`), under that binary's rules: today's
/// rules over the same fields with no stamp.
#[derive(Clone, PartialEq, prost::Message)]
struct OldObjectHead {
    #[prost(bytes = "vec", tag = "1")]
    current: Vec<u8>,
    #[prost(int32, tag = "2")]
    current_kind: i32,
    #[prost(uint64, tag = "3")]
    last_version_seq: u64,
    #[prost(bytes = "vec", tag = "4")]
    null_version: Vec<u8>,
    #[prost(message, optional, tag = "5")]
    manifest_root: Option<ManifestRootRef>,
    #[prost(message, optional, tag = "6")]
    summary: Option<HeadSummary>,
    #[prost(uint64, tag = "7")]
    head_revision: u64,
    #[prost(bytes = "vec", tag = "8")]
    last_commit_id: Vec<u8>,
    #[prost(bool, tag = "9")]
    payload_inline: bool,
}

/// The pre-S6.23 binary's reader of a head body: `decode_body`'s rules (wire decode, R4: one encoding, an unknown field
/// refused, never stripped; then the body rules) over [`OldObjectHead`]. Not a `Body` impl: it claims no `schema_id`
/// of its own (md_registry's uniqueness scan).
fn old_reader(bytes: &[u8]) -> Result<OldObjectHead, MdCodecError> {
    let old = OldObjectHead::decode(bytes)
        .map_err(|_| MdCodecError::ValueMalformed("body does not decode"))?;
    if old.encode_to_vec() != bytes {
        return Err(MdCodecError::ValueMalformed(
            "body is not in canonical form",
        ));
    }
    ObjectHead {
        current: old.current.clone(),
        current_kind: old.current_kind,
        last_version_seq: old.last_version_seq,
        null_version: old.null_version.clone(),
        manifest_root: old.manifest_root.clone(),
        summary: old.summary.clone(),
        head_revision: old.head_revision,
        last_commit_id: old.last_commit_id.clone(),
        payload_inline: old.payload_inline,
        cleared_at_tso: 0,
    }
    .check()?;
    Ok(old)
}

/// An emptied head (an unversioned DELETE's) carrying `stamp`.
fn emptied(stamp: u64) -> ObjectHead {
    ObjectHead {
        current: vec![],
        current_kind: 0,
        null_version: vec![],
        manifest_root: None,
        summary: None,
        payload_inline: false,
        cleared_at_tso: stamp,
        ..head_object()
    }
}

/// S6.23 (XO ruling on Q4; the SEAM-03 owner's M2), ObjectHead field 10 `cleared_at_tso`:
/// - ALLOW: an emptied head carries the stamp; it round-trips through the writer and the reader rules.
/// - DENY (`check`): a head with a current version and a non-zero stamp is `MD_VALUE_MALFORMED`, at the writer
///   (`encode_body`) and at the reader (`decode_body` of its raw wire bytes); stamp 0 on it stays valid.
/// - Old readers: the stamped emptied head's bytes with field 10 stripped decode under the pre-S6.23 shape and pass its
///   rules, and LIST (`list::visible`) skips the head, as it skips every emptied head. The unstripped bytes are refused
///   at the body level by that older reader (R4: an unknown field is never stripped); at the value level the stamped
///   head's header requires `md.cleared_at`, so the older binary answers `MD_UNKNOWN_REQUIRED_CAPABILITY` before it
///   decodes the body (CP-019 `s623_cleared_at_capability_exactly_when_stamped_on_write_and_read`): a stamped head is
///   unreadable to a binary from before this field, never misread.
/// - The capability: a stamp requires `md.cleared_at` (0x0006), a zero stamp requires nothing; the field walker the
///   store's header rule uses finds exactly the non-zero stamp.
#[test]
fn s623_cleared_at_tso_only_on_an_emptied_head_and_old_readers() {
    use nv_stx_metadata::records::binding_settings::CLEARED_AT_CAP;
    use nv_stx_metadata::records::publication::cleared_at_field_present;
    let stamped = emptied((1_793_664_000_000 << 18) | 5);
    let bytes = encode_body(&stamped).unwrap();
    assert_eq!(decode_body::<ObjectHead>(&bytes).unwrap(), stamped);
    assert!(encode_body(&emptied(0)).is_ok());
    assert_eq!(stamped.required_caps(), vec![CLEARED_AT_CAP]);
    assert!(emptied(0).required_caps().is_empty());
    assert!(head_object().required_caps().is_empty());
    assert!(cleared_at_field_present(&bytes).unwrap());
    assert!(!cleared_at_field_present(&encode_body(&emptied(0)).unwrap()).unwrap());
    assert!(!cleared_at_field_present(&encode_body(&head_object()).unwrap()).unwrap());
    // DENY: a current version with a stamp, both ways
    let bad = ObjectHead {
        cleared_at_tso: 7,
        ..head_object()
    };
    assert!(matches!(
        encode_body(&bad),
        Err(MdCodecError::ValueMalformed(_))
    ));
    assert!(matches!(
        decode_body::<ObjectHead>(&bad.encode_to_vec()),
        Err(MdCodecError::ValueMalformed(_))
    ));
    assert!(encode_body(&head_object()).is_ok(), "PRESERVE: no stamp");
    // old readers: field 10 (tag 0x50, varint) stripped
    let field_10 = {
        let mut f = vec![0x50];
        prost::encoding::encode_varint(stamped.cleared_at_tso, &mut f);
        f
    };
    let at = bytes
        .windows(field_10.len())
        .position(|w| w == field_10.as_slice())
        .unwrap();
    let mut stripped = bytes.clone();
    stripped.drain(at..at + field_10.len());
    let old = old_reader(&stripped).unwrap();
    assert!(old.current.is_empty() && old.summary.is_none());
    let as_today: ObjectHead = decode_body(&stripped).unwrap();
    assert_eq!(as_today.cleared_at_tso, 0);
    assert_eq!(nv_stx_metadata::list::visible(&as_today).unwrap(), None);
    assert_eq!(nv_stx_metadata::list::visible(&stamped).unwrap(), None);
    assert!(matches!(
        old_reader(&bytes),
        Err(MdCodecError::ValueMalformed(_))
    ));
    // PRESERVE: the older reader still reads an unstamped head (a gate-closed DELETE's)
    assert!(old_reader(&encode_body(&emptied(0)).unwrap()).is_ok());
}
