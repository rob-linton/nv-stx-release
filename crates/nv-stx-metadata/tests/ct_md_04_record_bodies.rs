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
use nv_stx_metadata::authority::{
    FAMILY_RECORD_DIRECTORY, FAMILY_RECORD_OWNER, ManifestPageKey, NamespaceKey, Record,
};
use nv_stx_metadata::records::publication::{Body, decode_body, encode_body};
use nv_stx_metadata::records::record_directory::{
    MANIFEST_PAGE_SCHEMA_ID, MAX_MANIFEST_PAGE_BYTES, ManifestPageBody, Placement, ProtectionState,
    RecordDirectoryEntry, RecordOwner, RecordRepresentation, ReprTag,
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
        other => panic!("no expected value for ok case {other}"),
    }
}

#[test]
fn ct_md_04_record_directory_golden() {
    let all = cases();
    let (ok, bad): (Vec<_>, Vec<_>) = all.iter().partition(|c| c.ok);
    assert_eq!((ok.len(), bad.len()), (2, 25), "case set changed");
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
