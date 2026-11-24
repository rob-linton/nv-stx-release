//! CT-MD-04 body half, SEAM-03 0.13 §3.6.11: RecordDirectory `0x22` (`0x0307`) and the inline ManifestPage `0x20`
//! (`0x0401`).
//!
//! - **Golden.** `schemas/records/md/fixtures/record-bodies/v1/cases.hex` is laid by
//!   `tools/fixture-ref/md_record_bodies.py`, which writes the protobuf wire format itself.
//!   - Every `ok` case decodes to the value built here (independently of the reference) and re-encodes byte for byte.
//!   - Every negative is `MD_VALUE_MALFORMED` (R1-R4, R9-R11), and `encode_body` refuses the same values.
//! - **ManifestPage:** the SEAM-04 page fixtures go in and out verbatim. Empty, 32 KiB + 1 and an unknown
//!   `schema_version` are refused (R12).
//! - **Registry:** `key-layout.v1.toml` lists exactly these two schemas for `0x20` and `0x22`, with the `Record`
//!   constants.
//! - **Non-vacuity:** the case counts are asserted.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nv_stx_errors::md;
use nv_stx_metadata::MdCodecError;
use nv_stx_metadata::authority::{
    FAMILY_RECORD_DIRECTORY, FAMILY_RECORD_OWNER, ManifestPageKey, NamespaceKey, Record,
};
use nv_stx_metadata::records::publication::{Body, decode_body, encode_body};
use nv_stx_metadata::records::record_directory::{
    CoverageLevel, MANIFEST_PAGE_SCHEMA_ID, MAX_MANIFEST_PAGE_BYTES, ManifestPageBody, Placement,
    ProtectionCoverage, ProtectionState, RecordDirectoryEntry, RecordOwner, RecordRepresentation,
    ReprTag, StripeRef,
};
use nv_stx_metadata::value::FAMILY_MANIFEST_PAGE;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Case {
    name: String,
    ok: bool,
    bytes: Vec<u8>,
}

fn cases() -> Vec<Case> {
    let text = std::fs::read_to_string(
        root().join("schemas/records/md/fixtures/record-bodies/v1/cases.hex"),
    )
    .unwrap();
    let mut out = Vec::new();
    for block in text.split("\n\n").filter(|b| b.contains("# name: ")) {
        let (mut name, mut expect, mut hex) = (None, None, String::new());
        for line in block.lines() {
            if let Some(v) = line.strip_prefix("# name: ") {
                name = Some(v.to_string());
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
            ok: expect == "ok",
            bytes,
        });
    }
    out
}

fn tag(code: u32) -> Option<ReprTag> {
    Some(ReprTag { code, version: 1 })
}

fn placement(node: u8, flush: u32, qual: u32) -> Placement {
    Placement {
        node_id: vec![node; 16],
        pool_id: vec![0x50; 16],
        locator: (0u8..80).collect(),
        placement_generation: 3,
        allocation_generation: 7,
        flush_profile: flush,
        qualification: qual,
        writer_epoch: 2,
    }
}

fn live() -> RecordDirectoryEntry {
    RecordDirectoryEntry {
        record_id: vec![0x52; 16],
        security_domain: vec![0x53; 16],
        representation: Some(RecordRepresentation {
            compression: tag(0x0101),
            encryption: tag(0x0201),
            chunking: tag(0x0301),
            representation_version: 1,
            checksum_code: 1,
        }),
        logical_length: 1 << 20,
        stored_length: (1 << 20) + 4096,
        placements: vec![placement(0x4E, 1, 1)],
        protection_state: ProtectionState::Protected as i32,
        live_generation: 1,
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

/// S4.32 S5a: three copies on three nodes (the reference's `THREE`).
fn three() -> Vec<Placement> {
    vec![
        placement(0x4E, 1, 1),
        placement(0x4F, 1, 1),
        placement(0x51, 1, 1),
    ]
}

fn coverage(
    below: bool,
    distinct: u32,
    tolerated: u32,
    level: CoverageLevel,
) -> ProtectionCoverage {
    ProtectionCoverage {
        below_policy: below,
        distinct_servers: distinct,
        tolerated_servers: tolerated,
        level: level as i32,
    }
}

fn expected(name: &str) -> RecordDirectoryEntry {
    match name {
        "live-protected" => live(),
        "retiring-with-key-ref" => RecordDirectoryEntry {
            protection_state: ProtectionState::Retiring as i32,
            retiring_since_ts: Some(0),
            key_ref: vec![0x4B; 96],
            fingerprint: vec![0x46; 32],
            placements: vec![placement(0x4E, 1, 1), placement(0x4F, 99, 2)],
            ..live()
        },
        "coverage-server-three" => RecordDirectoryEntry {
            placements: three(),
            coverage: Some(coverage(false, 3, 2, CoverageLevel::Server)),
            ..live()
        },
        "coverage-below-policy-unbound" => RecordDirectoryEntry {
            coverage: Some(coverage(true, 0, 0, CoverageLevel::Node)),
            ..live()
        },
        other => panic!("no expected value for ok case {other}"),
    }
}

#[test]
fn ct_md_04_record_directory_golden() {
    let all = cases();
    let (ok, bad): (Vec<_>, Vec<_>) = all.iter().partition(|c| c.ok);
    assert_eq!((ok.len(), bad.len()), (4, 31), "case set changed");
    for c in ok {
        let e: RecordDirectoryEntry =
            decode_body(&c.bytes).unwrap_or_else(|e| panic!("{}: {e:?}", c.name));
        assert_eq!(e, expected(&c.name), "{}", c.name);
        assert_eq!(encode_body(&e).unwrap(), c.bytes, "{}: re-encode", c.name);
        // through the Record trait as a store would
        let mut out = Vec::new();
        Record::encode_body(&e, &mut out).unwrap();
        assert_eq!(out, c.bytes, "{}", c.name);
        assert_eq!(
            <RecordDirectoryEntry as Record>::decode_body(&out, 1).unwrap(),
            e
        );
    }
    for c in bad {
        // S4.12 slice 1: under `ec-provisional` R11 accepts a well-formed stripe reference, so the fixture's
        // `stripe-present` (stripe_id 0x45 × 16, member_index 1, laid by the independent reference) is a live entry
        // with that stripe, decoded and re-encoded byte for byte; without the feature it stays refused below
        #[cfg(feature = "ec-provisional")]
        if c.name == "stripe-present" {
            let e: RecordDirectoryEntry = decode_body(&c.bytes).expect("stripe-present decodes");
            let want = RecordDirectoryEntry {
                stripe: Some(nv_stx_metadata::records::record_directory::StripeRef {
                    stripe_id: vec![0x45; 16],
                    member_index: 1,
                    member_count: 0,
                }),
                ..live()
            };
            assert_eq!(e, want);
            assert_eq!(
                encode_body(&e).unwrap(),
                c.bytes,
                "stripe-present re-encodes"
            );
            continue;
        }
        let r: Result<RecordDirectoryEntry, _> = decode_body(&c.bytes);
        let err = r.expect_err(&c.name);
        assert_eq!(
            nv_stx_errors::NvStxError::from(err).code(),
            md::MD_VALUE_MALFORMED,
            "{}",
            c.name
        );
    }
}

#[test]
fn writers_refuse_what_readers_refuse() {
    // a few rule breaks built in Rust: encode_body applies the same check before writing (R9-R11)
    let mut no_place = live();
    no_place.placements.clear();
    let mut short_loc = live();
    short_loc.placements[0].locator.pop();
    let mut stripe = live();
    stripe.stripe = Some(Default::default());
    let mut wrong_family = live();
    wrong_family.representation.as_mut().unwrap().chunking = tag(0x0101);
    for (what, e) in [
        ("no placements", no_place),
        ("short locator", short_loc),
        ("stripe", stripe),
        ("wrong family", wrong_family),
    ] {
        assert!(encode_body(&e).is_err(), "{what}");
        let mut out = Vec::new();
        assert!(Record::encode_body(&e, &mut out).is_err(), "{what}");
        assert!(out.is_empty(), "{what}: nothing written");
    }
    // PRESERVE: the valid entry writes
    encode_body(&live()).unwrap();
}

#[test]
fn r9_the_entry_owns_only_a_key_ending_in_its_record() {
    // D37 K2: the key is grouped under an object the body does not name, so R9 is the key's `0x22 ‖ record_id` tail
    let e = live();
    let key = |family: u8, id: [u8; 16]| {
        let mut k = vec![0x01, 0x30, 0xE7, 0x01, 0x02, 0x00, 0x01, family];
        k.extend_from_slice(&id);
        k
    };
    // ALLOW: its own record under 0x22
    assert!(e.owns_key(&key(0x22, [0x52; 16])).unwrap());
    // DENY: another record, another family, a key too short to hold one
    assert!(!e.owns_key(&key(0x22, [0x53; 16])).unwrap());
    assert!(!e.owns_key(&key(0x20, [0x52; 16])).unwrap());
    assert!(!e.owns_key(&[0x52; 16]).unwrap());
    // no self_key: the grouped key cannot be rebuilt from the body
    assert!(e.self_key().unwrap().is_none());
    // a body without a usable record_id is refused (the body check refuses it before any store)
    let mut z = live();
    z.record_id = vec![0x52; 15];
    assert!(z.owns_key(&key(0x22, [0x52; 16])).is_err());
    assert!(e.state().unwrap() == ProtectionState::Protected);
}

fn owner() -> RecordOwner {
    RecordOwner {
        record_id: vec![0x52; 16],
        bucket_id: vec![0x42; 16],
        key: b"a/b.bin".to_vec(),
        generation: vec![0x47; 16],
        staging_lease: vec![0x4C; 16],
    }
}

#[test]
fn record_owner_intent_round_trips_and_names_its_record() {
    // ALLOW: a full intent writes, reads back equal, and its self key is `0x2B ‖ record_id`
    let o = owner();
    assert_eq!(
        decode_body::<RecordOwner>(&encode_body(&o).unwrap()).unwrap(),
        o
    );
    assert_eq!(
        <RecordOwner as Record>::SCHEMA_ID,
        <RecordOwner as Body>::SCHEMA_ID
    );
    assert_eq!(<RecordOwner as Record>::FAMILY, FAMILY_RECORD_OWNER);
    let k = o.self_key().unwrap().unwrap();
    assert_eq!(k.record.as_bytes(), &[0x52; 16]);
    // DENY: every id is required and non-zero, and the key must be a SEAM-02 ObjectKey
    let refused = |f: &dyn Fn(&mut RecordOwner)| {
        let mut b = owner();
        f(&mut b);
        assert!(encode_body(&b).is_err());
    };
    refused(&|b| b.record_id = vec![0; 16]);
    refused(&|b| b.bucket_id.clear());
    refused(&|b| b.key.clear());
    refused(&|b| b.generation = vec![0x47; 15]);
    refused(&|b| b.staging_lease = vec![0; 16]);
}

/// S4.2 task 4 (SEAM-03 §3.15, L841): the RecordPin `0x23` body and key.
#[test]
fn record_pin_round_trips_and_its_key_is_record_kind_holder() {
    use nv_stx_metadata::authority::{FAMILY_RECORD_PIN, RecordPinKey};
    use nv_stx_metadata::key::read_header;
    use nv_stx_metadata::records::record_directory::{PinKind, RECORD_PIN_SCHEMA_ID, RecordPin};
    use nv_stx_types::NamespaceScope;
    use nv_stx_types::id::{NamespaceId, RecordId, TenantId};
    // ALLOW: a held pin and an expiring one write and read back equal
    let held = RecordPin {
        live_generation_at_pin: 3,
        created_ns: 1_700_000_000_000_000_000,
        expires_ns: None,
    };
    for p in [
        held.clone(),
        RecordPin {
            expires_ns: Some(held.created_ns + 1),
            ..held.clone()
        },
    ] {
        assert_eq!(
            decode_body::<RecordPin>(&encode_body(&p).unwrap()).unwrap(),
            p
        );
    }
    assert_eq!(<RecordPin as Record>::SCHEMA_ID, RECORD_PIN_SCHEMA_ID);
    assert_eq!(
        <RecordPin as Record>::SCHEMA_ID,
        <RecordPin as Body>::SCHEMA_ID
    );
    assert_eq!(<RecordPin as Record>::FAMILY, FAMILY_RECORD_PIN);
    // DENY: generation 0, a negative creation time, an expiry not after creation
    for bad in [
        RecordPin {
            live_generation_at_pin: 0,
            ..held.clone()
        },
        RecordPin {
            created_ns: -1,
            ..held.clone()
        },
        RecordPin {
            expires_ns: Some(held.created_ns),
            ..held.clone()
        },
    ] {
        assert!(encode_body(&bad).is_err(), "{bad:?}");
    }
    // the key: 0x23 ‖ record_id ‖ pin_kind ‖ holder, in the namespace's header, and the kind codes are closed
    let ns = NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    };
    let k = RecordPinKey {
        record: RecordId::from_bytes([0x52; 16]).unwrap(),
        kind: PinKind::Upload,
        holder: [0x55; 16],
    }
    .encode_in(&ns)
    .unwrap();
    let (h, tail) = read_header(&k).unwrap();
    assert_eq!(h.record_family, FAMILY_RECORD_PIN);
    let mut want = vec![0x52; 16];
    want.push(2);
    want.extend_from_slice(&[0x55; 16]);
    assert!(k.ends_with(&want), "{k:02x?} / {tail:?}");
    for (code, kind) in [
        (1, PinKind::Version),
        (2, PinKind::Upload),
        (3, PinKind::Staging),
        (4, PinKind::Backup),
        (5, PinKind::Snapshot),
    ] {
        assert_eq!(PinKind::try_from(code).unwrap(), kind);
    }
    assert!(PinKind::try_from(0).is_err());
    assert!(PinKind::try_from(6).is_err());
}

fn pf_fixture(name: &str) -> Vec<u8> {
    let text = std::fs::read_to_string(
        root()
            .join("schemas/formats/fixtures/pf/manifest-page/v1")
            .join(name),
    )
    .unwrap();
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let data = line.split('#').next().unwrap();
        for tok in data.split_whitespace() {
            out.push(u8::from_str_radix(tok, 16).unwrap());
        }
    }
    out
}

#[test]
fn r12_manifest_page_is_verbatim_and_bounded() {
    for name in ["leaf-root.hex", "max-entries.hex"] {
        let page = pf_fixture(name);
        assert!(
            !page.is_empty() && page.len() <= MAX_MANIFEST_PAGE_BYTES,
            "{name}"
        );
        let body = ManifestPageBody::new(page.clone()).unwrap();
        let mut out = Vec::new();
        Record::encode_body(&body, &mut out).unwrap();
        // PRESERVE: written and read back byte for byte, never re-encoded
        assert_eq!(out, page, "{name}");
        let back = <ManifestPageBody as Record>::decode_body(&out, 1).unwrap();
        assert_eq!(back.as_bytes(), page.as_slice(), "{name}");
    }
    // DENY: empty, one byte over 32 KiB, a newer and an unknown schema_version
    assert!(ManifestPageBody::new(vec![]).is_err());
    assert!(ManifestPageBody::new(vec![0; MAX_MANIFEST_PAGE_BYTES + 1]).is_err());
    assert!(ManifestPageBody::new(vec![0; MAX_MANIFEST_PAGE_BYTES]).is_ok());
    let page = pf_fixture("leaf-root.hex");
    assert_eq!(
        <ManifestPageBody as Record>::decode_body(&page, 2)
            .unwrap_err()
            .code(),
        md::MD_SCHEMA_TOO_NEW
    );
    assert_eq!(
        <ManifestPageBody as Record>::decode_body(&page, 0)
            .unwrap_err()
            .code(),
        md::MD_VALUE_MALFORMED
    );
    assert!(<ManifestPageBody as Record>::decode_body(&[], 1).is_err());
}

#[test]
fn registry_lists_both_bodies() {
    // the second, independent check of the registry (the first is md_registry.py at generation)
    let text =
        std::fs::read_to_string(root().join("schemas/records/md/key-layout.v1.toml")).unwrap();
    let v: toml::Table = text.parse().unwrap();
    let schemas = |tag: u8| -> Vec<(u16, u16, String)> {
        let f = v["family"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_table().unwrap())
            .find(|t| {
                t["domain"].as_str() == Some("namespace")
                    && t["tag"].as_integer() == Some(i64::from(tag))
            })
            .unwrap();
        f["schemas"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                let s = s.as_table().unwrap();
                (
                    u16::try_from(s["id"].as_integer().unwrap()).unwrap(),
                    u16::try_from(s["version"].as_integer().unwrap()).unwrap(),
                    s["file"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };
    assert_eq!(
        schemas(FAMILY_RECORD_DIRECTORY),
        vec![(
            <RecordDirectoryEntry as Record>::SCHEMA_ID,
            <RecordDirectoryEntry as Record>::SCHEMA_VERSION,
            "record-directory.v1.proto".to_string()
        )]
    );
    assert_eq!(
        <RecordDirectoryEntry as Record>::SCHEMA_ID,
        <RecordDirectoryEntry as Body>::SCHEMA_ID
    );
    assert_eq!(
        schemas(FAMILY_MANIFEST_PAGE),
        vec![(
            MANIFEST_PAGE_SCHEMA_ID,
            <ManifestPageBody as Record>::SCHEMA_VERSION,
            "SEAM-04-persistence-format.md §3.13".to_string()
        )]
    );
    assert_eq!(<ManifestPageBody as Record>::FAMILY, FAMILY_MANIFEST_PAGE);
    // the key types are the §3.6.3 tuples, grouped under their object since D37 K2 (checked byte for byte in the
    // authority tests)
    let _ = ManifestPageKey {
        bucket: nv_stx_types::id::BucketId::from_bytes([0x42; 16]).unwrap(),
        key: nv_stx_types::name::ObjectKey::from_wire_bytes(b"k").unwrap(),
        manifest: nv_stx_types::id::ManifestId::from_bytes([0x4D; 16]).unwrap(),
        page: 0,
    };
}

/// S4.12 slice 1, R11 under `ec-provisional`. ALLOW: a stripe reference with a 16-byte non-zero `EcGroupId` and a member
/// index below 255 is written and read back. DENY: a zero, empty or 15-byte stripe ID and member index 255 are refused
/// by the writer.
#[cfg(feature = "ec-provisional")]
#[test]
fn r11_accepts_a_well_formed_stripe_under_ec_provisional() {
    use nv_stx_metadata::records::record_directory::StripeRef;
    let with = |stripe_id: Vec<u8>, member_index: u32| RecordDirectoryEntry {
        stripe: Some(StripeRef {
            stripe_id,
            member_index,
            member_count: 0,
        }),
        ..live()
    };
    let ok = with(vec![0x45; 16], 5);
    let bytes = encode_body(&ok).expect("a well-formed stripe is written");
    assert_eq!(decode_body::<RecordDirectoryEntry>(&bytes).unwrap(), ok);
    for (what, e) in [
        ("zero id", with(vec![0; 16], 0)),
        ("empty id", with(Vec::new(), 0)),
        ("short id", with(vec![0x45; 15], 0)),
        ("index 255", with(vec![0x45; 16], 255)),
    ] {
        assert!(encode_body(&e).is_err(), "{what}");
    }
}

/// Without `ec-provisional` R11 refuses every stripe reference, a well-formed one included ("EC is M2").
#[cfg(not(feature = "ec-provisional"))]
#[test]
fn r11_refuses_every_stripe_without_ec_provisional() {
    let e = RecordDirectoryEntry {
        stripe: Some(nv_stx_metadata::records::record_directory::StripeRef {
            stripe_id: vec![0x45; 16],
            member_index: 1,
            member_count: 0,
        }),
        ..live()
    };
    assert!(encode_body(&e).is_err());
}

/// S4.12 slice 1: the StripeDescriptor `0x25` body is the SEAM-04 descriptor bytes verbatim (schema 0x0402, version 1).
/// ALLOW: bytes starting `NVSTXSTR` go in and come out unchanged. DENY: another magic, an empty value, a value over the
/// 255-member bound and an unknown schema version are refused.
#[cfg(feature = "ec-provisional")]
#[test]
fn the_stripe_descriptor_body_is_stored_verbatim() {
    use nv_stx_metadata::authority::{FAMILY_STRIPE_DESCRIPTOR, StripeDescriptorKey};
    use nv_stx_metadata::records::record_directory::{
        MAX_STRIPE_DESCRIPTOR_BYTES, STRIPE_DESCRIPTOR_SCHEMA_ID, StripeDescriptorBody,
    };
    let mut raw = b"NVSTXSTR".to_vec();
    raw.extend_from_slice(&[0xA5; 388]);
    let body = StripeDescriptorBody::new(raw.clone()).unwrap();
    let mut out = Vec::new();
    Record::encode_body(&body, &mut out).unwrap();
    assert_eq!(out, raw);
    assert_eq!(
        <StripeDescriptorBody as Record>::decode_body(&out, 1).unwrap(),
        body
    );
    assert!(<StripeDescriptorBody as Record>::decode_body(&out, 2).is_err());
    assert_eq!(
        <StripeDescriptorBody as Record>::FAMILY,
        FAMILY_STRIPE_DESCRIPTOR
    );
    assert_eq!(FAMILY_STRIPE_DESCRIPTOR, 0x25);
    assert_eq!(
        <StripeDescriptorBody as Record>::SCHEMA_ID,
        STRIPE_DESCRIPTOR_SCHEMA_ID
    );
    let mut long = b"NVSTXSTR".to_vec();
    long.resize(MAX_STRIPE_DESCRIPTOR_BYTES + 1, 0);
    for (what, bytes) in [
        ("magic", b"NVSTXMPG".to_vec()),
        ("empty", Vec::new()),
        ("over the bound", long),
    ] {
        assert!(StripeDescriptorBody::new(bytes).is_err(), "{what}");
    }
    let _ = StripeDescriptorKey {
        stripe: nv_stx_types::id::EcGroupId::from_bytes([0x0B; 16]).unwrap(),
    };
}

// ---- S4.32 S5a: RecordDirectoryEntry field 16 `coverage`, decode only, behind the protocol floor ----

/// The RecordDirectoryEntry message exactly as every decoder before S4.32 S5a has it (fields 1-15, main at
/// `40e2d93c17`), so the strict decoder (`decode_body`: wire decode, R4's canonical re-encode, then the rules) runs here
/// as a protocol-3 storage runs it.
#[derive(Clone, PartialEq, ::prost::Message)]
struct EntryBeforeS5a {
    #[prost(bytes = "vec", tag = "1")]
    record_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    security_domain: Vec<u8>,
    #[prost(message, optional, tag = "3")]
    representation: Option<RecordRepresentation>,
    #[prost(uint64, tag = "4")]
    logical_length: u64,
    #[prost(uint64, tag = "5")]
    stored_length: u64,
    #[prost(message, repeated, tag = "6")]
    placements: Vec<Placement>,
    #[prost(enumeration = "ProtectionState", tag = "7")]
    protection_state: i32,
    #[prost(uint64, tag = "8")]
    live_generation: u64,
    #[prost(uint64, optional, tag = "9")]
    retiring_since_ts: Option<u64>,
    #[prost(uint32, tag = "10")]
    pin_count_hint: u32,
    #[prost(bytes = "vec", tag = "11")]
    key_ref: Vec<u8>,
    #[prost(bytes = "vec", tag = "12")]
    fingerprint: Vec<u8>,
    #[prost(message, optional, tag = "13")]
    stripe: Option<StripeRef>,
    #[prost(uint64, tag = "14")]
    protection_receipt_generation: u64,
    #[prost(uint32, tag = "15")]
    payload_crc32c: u32,
}

impl EntryBeforeS5a {
    fn now(&self) -> RecordDirectoryEntry {
        RecordDirectoryEntry {
            record_id: self.record_id.clone(),
            security_domain: self.security_domain.clone(),
            representation: self.representation.clone(),
            logical_length: self.logical_length,
            stored_length: self.stored_length,
            placements: self.placements.clone(),
            protection_state: self.protection_state,
            live_generation: self.live_generation,
            retiring_since_ts: self.retiring_since_ts,
            pin_count_hint: self.pin_count_hint,
            key_ref: self.key_ref.clone(),
            fingerprint: self.fingerprint.clone(),
            stripe: self.stripe.clone(),
            protection_receipt_generation: self.protection_receipt_generation,
            payload_crc32c: self.payload_crc32c,
            coverage: None,
        }
    }
}

/// main's strict decoder (`publication::decode_body`, publication.rs:811-819 at `40e2d93c17`) over main's message:
/// wire decode, R4's canonical re-encode compare (an unknown field is refused, never stripped), then the rules, which
/// for a fieldless entry are today's (R1-R2, R9-R11). A copy, not a `Body` impl: one `schema_id` has one body (§3.5,
/// `md_registry.py`).
fn decode_before_s5a(bytes: &[u8]) -> Result<EntryBeforeS5a, MdCodecError> {
    use prost::Message as _;
    let b = EntryBeforeS5a::decode(bytes)
        .map_err(|_| MdCodecError::ValueMalformed("body does not decode"))?;
    if b.encode_to_vec() != bytes {
        return Err(MdCodecError::ValueMalformed(
            "body is not in canonical form",
        ));
    }
    b.now().check()?;
    Ok(b)
}

/// main's encoder over main's message (`publication::encode_body`: the rules, then the bytes).
fn encode_before_s5a(b: &EntryBeforeS5a) -> Vec<u8> {
    use prost::Message as _;
    b.now().check().unwrap();
    b.encode_to_vec()
}

fn golden(name: &str) -> Vec<u8> {
    cases()
        .into_iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no case {name}"))
        .bytes
}

/// S4.32 S5a RED (the reason for the floor gate): a protocol-3 decoder refuses every row carrying field 16
/// (`MD_VALUE_MALFORMED`, R4: the unknown field is refused, never stripped), fail closed. The new decoder accepts the
/// same bytes and re-encodes them byte for byte.
#[test]
fn s432_s5a_a_protocol_3_decoder_refuses_a_coverage_row_and_the_new_one_round_trips_it() {
    for name in ["coverage-server-three", "coverage-below-policy-unbound"] {
        let bytes = golden(name);
        let err = decode_before_s5a(&bytes).expect_err(name);
        assert_eq!(
            nv_stx_errors::NvStxError::from(err).code(),
            md::MD_VALUE_MALFORMED,
            "{name}: RED, the old decoder"
        );
        let e: RecordDirectoryEntry = decode_body(&bytes).unwrap();
        assert!(e.coverage.is_some(), "{name}");
        assert_eq!(encode_body(&e).unwrap(), bytes, "{name}: byte for byte");
        let mut out = Vec::new();
        Record::encode_body(&e, &mut out).unwrap();
        assert_eq!(out, bytes, "{name}: through Record");
        assert_eq!(
            <RecordDirectoryEntry as Record>::decode_body(&bytes, 1).unwrap(),
            e
        );
    }
}

/// S4.32 S5a PRESERVE: a row without field 16 is the same bytes under both decoders and both encoders: the old decoder
/// still reads every fieldless golden (a protocol-3 storage keeps reading what a protocol-4 one writes below the
/// floor), each re-encodes byte-identical, and the new value carries no coverage.
#[test]
fn s432_s5a_preserve_a_fieldless_row_is_byte_identical() {
    for name in ["live-protected", "retiring-with-key-ref"] {
        let bytes = golden(name);
        let old = decode_before_s5a(&bytes).unwrap();
        let new: RecordDirectoryEntry = decode_body(&bytes).unwrap();
        assert_eq!(old.now(), new, "{name}");
        assert!(new.coverage.is_none(), "{name}");
        assert_eq!(encode_before_s5a(&old), bytes, "{name}: old encoder");
        assert_eq!(encode_body(&new).unwrap(), bytes, "{name}: new encoder");
    }
    // a value built today without coverage encodes exactly as the old message
    let today = live();
    let old = decode_before_s5a(&encode_body(&today).unwrap()).unwrap();
    assert_eq!(encode_before_s5a(&old), encode_body(&today).unwrap());
}

/// S4.32 S5a coverage rule, writer half: `encode_body` refuses the coverage the decoder refuses (nothing written), and the two
/// accepted shapes write.
#[test]
fn s432_s5a_writers_refuse_the_coverage_readers_refuse() {
    let with = |c: ProtectionCoverage, placements: Vec<Placement>| RecordDirectoryEntry {
        placements,
        coverage: Some(c),
        ..live()
    };
    for (what, e) in [
        (
            "level unspecified",
            with(coverage(true, 0, 0, CoverageLevel::Unspecified), three()),
        ),
        (
            "unknown level",
            with(
                ProtectionCoverage {
                    level: 6,
                    ..coverage(true, 0, 0, CoverageLevel::Node)
                },
                three(),
            ),
        ),
        (
            "tolerates every server",
            with(coverage(false, 3, 3, CoverageLevel::Server), three()),
        ),
        (
            "tolerates a loss unbound",
            with(coverage(true, 0, 1, CoverageLevel::Node), three()),
        ),
        (
            "more servers than placements",
            with(
                coverage(false, 3, 2, CoverageLevel::Server),
                vec![placement(0x4E, 1, 1)],
            ),
        ),
    ] {
        assert!(encode_body(&e).is_err(), "{what}");
        let mut out = Vec::new();
        assert!(Record::encode_body(&e, &mut out).is_err(), "{what}");
        assert!(out.is_empty(), "{what}: nothing written");
    }
    // ALLOW: F (3 servers, tolerates 2) and D2 (2 servers over 3 copies, tolerates 1)
    encode_body(&with(coverage(false, 3, 2, CoverageLevel::Server), three())).unwrap();
    encode_body(&with(coverage(true, 2, 1, CoverageLevel::Server), three())).unwrap();
}

/// S4.32 S5a (the SEAM-11 condition 1 helper for S5): field 16 is writable only under a record floor of at least
/// `COVERAGE_PROTOCOL` (4); every floor a pre-S5a cluster can hold refuses it.
#[test]
fn s432_s5a_coverage_is_writable_only_at_floor_4() {
    use nv_stx_metadata::records::cluster_membership::{
        COVERAGE_PROTOCOL, PENDING_LIST_PROTOCOL, WINDOWLESS_PROTOCOL,
    };
    use nv_stx_metadata::records::record_directory::coverage_writable;
    assert_eq!(COVERAGE_PROTOCOL, 4);
    for floor in [0, 1, WINDOWLESS_PROTOCOL, PENDING_LIST_PROTOCOL] {
        assert!(!coverage_writable(floor), "DENY floor {floor}");
    }
    for floor in [COVERAGE_PROTOCOL, COVERAGE_PROTOCOL + 1, u32::MAX] {
        assert!(coverage_writable(floor), "ALLOW floor {floor}");
    }
}

/// The S5a coverage rule as a protocol-4 decoder holds it (placements only), mirrored here so the test shows why the
/// stripe-row form needs its own floor.
#[cfg(feature = "ec-provisional")]
fn s5a_rule_accepts(c: &ProtectionCoverage, placements: usize) -> bool {
    CoverageLevel::try_from(c.level).is_ok_and(|l| l != CoverageLevel::Unspecified)
        && usize::try_from(c.distinct_servers).is_ok_and(|d| d <= placements)
        && c.tolerated_servers < c.distinct_servers.max(1)
}

/// One erasure-coded member row (one placement) of a stripe naming `member_count` members (0: none), with `coverage`.
#[cfg(feature = "ec-provisional")]
fn stripe_row(member_count: u32, coverage: Option<ProtectionCoverage>) -> RecordDirectoryEntry {
    RecordDirectoryEntry {
        stripe: Some(StripeRef {
            stripe_id: vec![0x45; 16],
            member_index: 2,
            member_count,
        }),
        coverage,
        ..live()
    }
}

/// Writer refuses (nothing written) and reader refuses the same bytes (`MD_VALUE_MALFORMED`).
#[cfg(feature = "ec-provisional")]
fn refused_both_ways(e: &RecordDirectoryEntry, what: &str) {
    use prost::Message as _;
    assert!(encode_body(e).is_err(), "{what}: writer refuses");
    let mut out = Vec::new();
    assert!(Record::encode_body(e, &mut out).is_err(), "{what}");
    assert!(out.is_empty(), "{what}: nothing written");
    let err = decode_body::<RecordDirectoryEntry>(&e.encode_to_vec()).expect_err(what);
    assert_eq!(
        nv_stx_errors::NvStxError::from(err).code(),
        md::MD_VALUE_MALFORMED,
        "{what}: reader refuses"
    );
}

/// S4.32 S5e part 3 (the SEAM-03 owner's ruling and nv-stx7's condition (1), 24 November 2026): the coverage rule over
/// the row's OWN shape, one check for writer and reader.
/// - ALLOW: an E3 stripe row (one placement, `member_count` 6 = k + m) carries its stripe's coverage (Server, 3
///   servers, tolerating 1), below policy too, written and read back by the new reader.
/// - DENY: `distinct_servers` above the stripe's k + m (7 > 6) on a stripe row, on write and on read; a stripe row
///   tolerating every server it names; a stripe row naming no member count falls back to the placements bound (3 > 1).
/// - DENY (PRESERVE): `distinct_servers` above the placements on a copy (non-stripe) row, on write and on read.
/// - RED (why the floor gates it): the protocol-4 rule refuses the same E3 stripe row (3 servers over 1 placement).
#[cfg(feature = "ec-provisional")]
#[test]
fn s432_s5e3_stripe_row_coverage_is_bound_by_the_stripe_not_the_placements() {
    let e3 = coverage(false, 3, 1, CoverageLevel::Server);
    // ALLOW
    let row = stripe_row(6, Some(e3.clone()));
    let bytes = encode_body(&row).expect("an E3 stripe row is written");
    assert_eq!(decode_body::<RecordDirectoryEntry>(&bytes).unwrap(), row);
    assert_eq!(row.coverage_bound(), 6);
    let below = stripe_row(6, Some(coverage(true, 3, 1, CoverageLevel::Server)));
    let bytes = encode_body(&below).expect("an E3 row below policy is written");
    assert_eq!(decode_body::<RecordDirectoryEntry>(&bytes).unwrap(), below);
    // RED: the protocol-4 decoder's rule refuses the stripe row
    assert!(
        !s5a_rule_accepts(&e3, row.placements.len()),
        "the old rule refuses 3 servers over 1 placement"
    );
    // DENY: more servers than the stripe's k + m
    refused_both_ways(
        &stripe_row(6, Some(coverage(false, 7, 1, CoverageLevel::Server))),
        "7 servers over a 6-member stripe",
    );
    // DENY: tolerating every server it names
    refused_both_ways(
        &stripe_row(6, Some(coverage(false, 3, 3, CoverageLevel::Server))),
        "tolerates all 3",
    );
    // DENY: no member count on the row: the placements bound
    refused_both_ways(&stripe_row(0, Some(e3.clone())), "stripe naming no count");
    // DENY: a member count that does not name this member, or above a stripe's members
    refused_both_ways(&stripe_row(2, None), "member_index 2 of 2");
    refused_both_ways(&stripe_row(256, None), "256 members");
    // DENY (PRESERVE): a copy row keeps the placements bound
    refused_both_ways(
        &RecordDirectoryEntry {
            coverage: Some(e3),
            ..live()
        },
        "3 servers over 1 copy",
    );
}

/// S4.32 S5e part 3 (nv-stx7 condition (2), the XO's requirement): a stripe row written below floor 5 carries no
/// field 16 and no member count, byte-identical to the row before S5e (the stripe-present golden's form: tags 1 and 2
/// only).
#[cfg(feature = "ec-provisional")]
#[test]
fn s432_s5e3_a_stripe_row_without_coverage_is_byte_identical() {
    let golden_row: RecordDirectoryEntry = decode_body(&golden("stripe-present")).unwrap();
    assert_eq!(golden_row.stripe.as_ref().unwrap().member_count, 0);
    assert!(golden_row.coverage.is_none());
    assert_eq!(encode_body(&golden_row).unwrap(), golden("stripe-present"));
}

/// S4.32 S5e part 3: stripe-row coverage is writable only at a floor of `STRIPE_COVERAGE_PROTOCOL` (5, XO NUMBER
/// REGISTER, 24 Nov 2026); copy rows keep `COVERAGE_PROTOCOL` (4).
#[test]
fn s432_s5e3_stripe_coverage_is_writable_only_at_floor_5() {
    use nv_stx_metadata::records::cluster_membership::{
        COVERAGE_PROTOCOL, STRIPE_COVERAGE_PROTOCOL,
    };
    use nv_stx_metadata::records::record_directory::{coverage_writable, stripe_coverage_writable};
    assert_eq!(STRIPE_COVERAGE_PROTOCOL, 5);
    for floor in [0, 3, COVERAGE_PROTOCOL] {
        assert!(!stripe_coverage_writable(floor), "DENY floor {floor}");
    }
    assert!(coverage_writable(COVERAGE_PROTOCOL), "copy rows at 4");
    for floor in [
        STRIPE_COVERAGE_PROTOCOL,
        STRIPE_COVERAGE_PROTOCOL + 1,
        u32::MAX,
    ] {
        assert!(stripe_coverage_writable(floor), "ALLOW floor {floor}");
    }
}

/// S4.9 slice 1: the FingerprintIndex `0x21` body against its golden bytes (laid by hand in
/// `schemas/records/md/fixtures/fingerprint-index/v1/two-candidates.hex`, no protobuf library), its refusals, the
/// append-if-absent rule and its key (`0x21 ‖ security_domain ‖ 0x01 ‖ digest ‖ encoding_version`).
#[test]
fn fingerprint_index_golden_refusals_and_key() {
    use nv_stx_metadata::authority::{FAMILY_FINGERPRINT_INDEX, FingerprintIndexKey};
    use nv_stx_metadata::key::read_header;
    use nv_stx_metadata::records::fingerprint_index::{
        FINGERPRINT_INDEX_SCHEMA_ID, FingerprintCandidate, FingerprintIndexEntry,
        MAX_FINGERPRINT_CANDIDATES,
    };
    use nv_stx_types::NamespaceScope;
    use nv_stx_types::id::{NamespaceId, SecurityDomainId, TenantId};
    let c = |b: u8, kv: u64| FingerprintCandidate {
        record_id: vec![b; 16],
        key_version: kv,
    };
    let two = FingerprintIndexEntry {
        candidates: vec![c(0x52, 3), c(0x53, 4)],
    };
    use prost::Message as _;
    let text = std::fs::read_to_string(
        root().join("schemas/records/md/fixtures/fingerprint-index/v1/two-candidates.hex"),
    )
    .unwrap();
    let text = text.trim();
    let golden: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect();
    // ALLOW: the golden bytes decode to the entry and the entry encodes to them
    assert_eq!(encode_body(&two).unwrap(), golden);
    assert_eq!(decode_body::<FingerprintIndexEntry>(&golden).unwrap(), two);
    assert_eq!(
        <FingerprintIndexEntry as Record>::SCHEMA_ID,
        FINGERPRINT_INDEX_SCHEMA_ID
    );
    assert_eq!(
        <FingerprintIndexEntry as Body>::SCHEMA_ID,
        FINGERPRINT_INDEX_SCHEMA_ID
    );
    assert_eq!(
        <FingerprintIndexEntry as Record>::FAMILY,
        FAMILY_FINGERPRINT_INDEX
    );
    // DENY: empty, nine candidates, a zero or short record ID, key version 0, a repeated record
    let nine = FingerprintIndexEntry {
        candidates: (1..=9).map(|b| c(b, 1)).collect(),
    };
    for bad in [
        FingerprintIndexEntry { candidates: vec![] },
        nine,
        FingerprintIndexEntry {
            candidates: vec![c(0, 1)],
        },
        FingerprintIndexEntry {
            candidates: vec![FingerprintCandidate {
                record_id: vec![0x52; 15],
                key_version: 1,
            }],
        },
        FingerprintIndexEntry {
            candidates: vec![c(0x52, 0)],
        },
        FingerprintIndexEntry {
            candidates: vec![c(0x52, 1), c(0x52, 2)],
        },
    ] {
        assert!(encode_body(&bad).is_err(), "{bad:?}");
        assert!(decode_body::<FingerprintIndexEntry>(&bad.encode_to_vec()).is_err());
    }
    // append-if-absent: a new record appends; the same record or a full entry writes nothing
    let three = FingerprintIndexEntry::appended(Some(&two), c(0x54, 4)).unwrap();
    assert_eq!(three.candidates.len(), 3);
    assert!(FingerprintIndexEntry::appended(Some(&two), c(0x52, 9)).is_none());
    let full = FingerprintIndexEntry {
        candidates: (1..=8).map(|b| c(b, 1)).collect(),
    };
    assert_eq!(full.candidates.len(), MAX_FINGERPRINT_CANDIDATES);
    assert!(FingerprintIndexEntry::appended(Some(&full), c(0x54, 1)).is_none());
    assert_eq!(
        FingerprintIndexEntry::appended(None, c(0x54, 1)).unwrap(),
        FingerprintIndexEntry {
            candidates: vec![c(0x54, 1)]
        }
    );
    // the key
    let ns = NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    };
    let key = FingerprintIndexKey {
        security_domain: SecurityDomainId::from_bytes([0x5D; 16]).unwrap(),
        digest: [0xF0; 32],
        encoding_version: 0x0601,
    };
    let k = key.encode_in(&ns).unwrap();
    let (h, _) = read_header(&k).unwrap();
    assert_eq!(h.record_family, FAMILY_FINGERPRINT_INDEX);
    let mut want = vec![0x5D; 16];
    want.push(0x01);
    want.extend_from_slice(&[0xF0; 32]);
    want.extend_from_slice(&[0x06, 0x01]);
    assert!(k.ends_with(&want), "{k:02x?}");
    assert!(
        FingerprintIndexKey {
            encoding_version: 0,
            ..key
        }
        .encode_in(&ns)
        .is_err()
    );
}
