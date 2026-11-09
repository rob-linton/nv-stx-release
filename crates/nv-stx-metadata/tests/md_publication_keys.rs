//! D36 S1a (`PLANS/implementation/notes/D36-WP-D0-14-15-throughput-plan.md`): the SEAM-03 §3.8 policy-stripe selection
//! and the §3.9 publication key set of `nv_stx_metadata::authority`. These are unit prerequisites of CT-MD-13 (stripe
//! guards) and CT-MD-11/-64 (the publication write set), whose real halves need a running broker.
//!
//! - T1 golden: `schemas/records/md/fixtures/policy-stripe/v1/stripes.tsv` comes only from the independent reference
//!   `tools/fixture-ref/md_stripe.py` (Python `hashlib`, `esc` re-implemented from §3.4.2). The test hashes with
//!   aws-lc-rs, as CP-019 will. Mutation checks show the golden can fail: a little-endian read or an unescaped key
//!   gives other stripes.
//! - T2 keys: every publication key passes `families::validate_key` and decodes to the family and fields it was built
//!   from. Isolation, both halves: the same target in the same namespace gives byte-identical keys (PRESERVE); the
//!   same bucket, key and generation in another namespace share no key (DENY, INV-MD-04).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_metadata::MdCodecError;
use nv_stx_metadata::authority::{
    FAMILY_OBJECT_HEAD, FAMILY_OBJECT_VERSION, FAMILY_OBJECT_VERSION_ORDER, FAMILY_POLICY_STRIPE,
    FAMILY_PROCESSING_STATE, PublicationKeys, PublicationTarget, STRIPE_SCOPE_BUCKET,
    STRIPE_SCOPE_NAMESPACE, STRIPES, publication_keys, stripe_from_digest, stripe_hash_input,
};
use nv_stx_metadata::families::{Domain, lookup, validate_key};
use nv_stx_metadata::key::{DomainClass, FAMILY_OBJECT_GROUP, read_header};
use std::path::PathBuf;

fn sha256(b: &[u8]) -> [u8; 32] {
    <[u8; 32]>::try_from(digest(&SHA256, b).as_ref()).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `hex`, or `rep:<byte hex>:<count>` for a long run of one byte.
fn key_field(s: &str) -> Vec<u8> {
    match s.strip_prefix("rep:") {
        Some(r) => {
            let (b, n) = r.split_once(':').unwrap();
            vec![u8::from_str_radix(b, 16).unwrap(); n.parse().unwrap()]
        }
        None => unhex(s),
    }
}

fn vectors() -> Vec<([u8; 16], Vec<u8>, u16)> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/md/fixtures/policy-stripe/v1/stripes.tsv");
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            assert_eq!(f.len(), 3, "{l}");
            let bucket = <[u8; 16]>::try_from(unhex(f[0]).as_slice()).unwrap();
            (bucket, key_field(f[1]), f[2].parse().unwrap())
        })
        .collect()
}

#[test]
fn stripe_golden_matches_the_independent_reference() {
    let v = vectors();
    assert_eq!(v.len(), 8, "the fixture holds the 8 reference vectors");
    for (bucket, key, want) in &v {
        let got = stripe_from_digest(&sha256(&stripe_hash_input(bucket, key)));
        assert_eq!(got, *want, "bucket {bucket:02x?} key len {}", key.len());
        assert!(got < STRIPES);
    }
}

#[test]
fn stripe_golden_can_fail() {
    let v = vectors();
    // A little-endian read of the first two digest bytes.
    let le = v.iter().filter(|(b, k, want)| {
        let d = sha256(&stripe_hash_input(b, k));
        u16::from_le_bytes([d[0], d[1]]) % STRIPES != *want
    });
    assert!(
        le.count() > 0,
        "a little-endian stripe read must break the golden"
    );
    // The raw key instead of `esc(key)`.
    let raw = v.iter().filter(|(b, k, want)| {
        let mut input = b.to_vec();
        input.extend_from_slice(k);
        stripe_from_digest(&sha256(&input)) != *want
    });
    assert!(raw.count() > 0, "an unescaped key must break the golden");
}

#[test]
fn stripe_hash_input_is_bucket_then_escaped_key() {
    let b = [0x30; 16];
    let mut want = b.to_vec();
    want.extend_from_slice(&[b'a', 0x00, 0xFF, b'b', 0x00, 0x01]);
    assert_eq!(stripe_hash_input(&b, b"a\x00b"), want);
    let mut empty = b.to_vec();
    empty.extend_from_slice(&[0x00, 0x01]);
    assert_eq!(stripe_hash_input(&b, b""), empty);
}

#[test]
fn stripe_from_digest_takes_the_big_endian_prefix_mod_s() {
    let mut d = [0u8; 32];
    d[0] = 0x12;
    d[1] = 0x34;
    assert_eq!(stripe_from_digest(&d), 0x1234 % 16);
    d[0] = 0xFF;
    d[1] = 0xFF;
    assert_eq!(stripe_from_digest(&d), 15);
}

const TENANT: [u8; 16] = [0xE0; 16];
const NS_A: [u8; 16] = [0xE1; 16];
const NS_B: [u8; 16] = [0xE9; 16];
const BUCKET: [u8; 16] = [0xE2; 16];
const GENERATION: [u8; 16] = [0xE3; 16];
const KEY: &[u8] = b"photos/2026/11/02/img\x00_0001.jpg";

fn target<'a>(ns: &'a [u8; 16], version_seq: u64) -> PublicationTarget<'a> {
    PublicationTarget {
        tenant: &TENANT,
        namespace: ns,
        bucket: &BUCKET,
        key: KEY,
        generation: &GENERATION,
        version_seq,
    }
}

fn all(k: &PublicationKeys) -> [(&'static str, &Vec<u8>); 6] {
    [
        ("policy_stripe_ns", &k.policy_stripe_ns),
        ("policy_stripe_bucket", &k.policy_stripe_bucket),
        ("head", &k.head),
        ("version", &k.version),
        ("order", &k.order),
        ("release_row", &k.release_row),
    ]
}

#[test]
fn publication_keys_validate_and_decode() {
    let k = publication_keys(&target(&NS_A, 7), 9).unwrap();
    // The registry name is the oracle for the FAMILY_* constants (§3.4.4 names, not tags).
    let families = [
        (FAMILY_POLICY_STRIPE, "PolicyStripe"),
        (FAMILY_POLICY_STRIPE, "PolicyStripe"),
        (FAMILY_OBJECT_HEAD, "ObjectHead"),
        (FAMILY_OBJECT_VERSION, "ObjectVersion"),
        (FAMILY_OBJECT_VERSION_ORDER, "ObjectVersionOrder"),
        (FAMILY_PROCESSING_STATE, "ProcessingState"),
    ];
    for ((name, bytes), (fam, registry_name)) in all(&k).into_iter().zip(families) {
        let (h, f) = validate_key(bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(h.domain, DomainClass::Namespace, "{name}");
        assert_eq!(h.tenant, Some(TENANT), "{name}");
        assert_eq!(h.namespace, Some(NS_A), "{name}");
        // D37 K1: the version, order and release row are in the object's group 0xE7, under their logical family
        let grouped = matches!(name, "version" | "order" | "release_row");
        let stored = if grouped { FAMILY_OBJECT_GROUP } else { fam };
        assert_eq!((h.family, h.record_family), (stored, fam), "{name}");
        let logical = lookup(Domain::Namespace, h.record_family).unwrap();
        assert_eq!(logical.name, registry_name, "{name}");
        assert_eq!(
            f.name,
            if grouped {
                "ObjectGroup"
            } else {
                registry_name
            },
            "{name}"
        );
    }

    let (_, mut r) = read_header(&k.policy_stripe_ns).unwrap();
    assert_eq!(r.byte().unwrap(), STRIPE_SCOPE_NAMESPACE);
    assert_eq!(r.id_or_zero().unwrap(), None);
    assert_eq!(r.u16().unwrap(), 9);
    r.finish().unwrap();

    let (_, mut r) = read_header(&k.policy_stripe_bucket).unwrap();
    assert_eq!(r.byte().unwrap(), STRIPE_SCOPE_BUCKET);
    assert_eq!(r.id().unwrap(), BUCKET);
    assert_eq!(r.u16().unwrap(), 9);
    r.finish().unwrap();

    let (_, mut r) = read_header(&k.head).unwrap();
    assert_eq!(r.id().unwrap(), BUCKET);
    assert_eq!(r.esc().unwrap(), KEY);
    r.finish().unwrap();

    // D37 K1: G = header ‖ 0xE7 ‖ bucket_id ‖ esc(key) ‖ logical family, then the family's own tail
    let (_, mut r) = read_header(&k.version).unwrap();
    assert_eq!(r.id().unwrap(), BUCKET);
    assert_eq!(r.esc().unwrap(), KEY);
    assert_eq!(r.byte().unwrap(), FAMILY_OBJECT_VERSION);
    assert_eq!(r.id().unwrap(), GENERATION);
    r.finish().unwrap();

    let (_, mut r) = read_header(&k.order).unwrap();
    assert_eq!(r.id().unwrap(), BUCKET);
    assert_eq!(r.esc().unwrap(), KEY);
    assert_eq!(r.byte().unwrap(), FAMILY_OBJECT_VERSION_ORDER);
    assert_eq!(r.inv_u64().unwrap(), 7);
    r.finish().unwrap();

    // The version release row: all-zero binding and binding_gen 0 (§3.4.4 `0x81`), then the generation.
    let (_, mut r) = read_header(&k.release_row).unwrap();
    assert_eq!(r.id().unwrap(), BUCKET);
    assert_eq!(r.esc().unwrap(), KEY);
    assert_eq!(r.byte().unwrap(), FAMILY_PROCESSING_STATE);
    assert_eq!(r.id_or_zero().unwrap(), None);
    assert_eq!(r.u64().unwrap(), 0);
    assert_eq!(r.id().unwrap(), GENERATION);
    r.finish().unwrap();
}

#[test]
fn version_order_is_newest_first() {
    let older = publication_keys(&target(&NS_A, 1), 0).unwrap();
    let newer = publication_keys(&target(&NS_A, 2), 0).unwrap();
    assert!(newer.order < older.order);
}

#[test]
fn every_stripe_has_its_own_key() {
    let keys: std::collections::BTreeSet<Vec<u8>> = (0..STRIPES)
        .flat_map(|s| {
            let k = publication_keys(&target(&NS_A, 1), s).unwrap();
            [k.policy_stripe_ns, k.policy_stripe_bucket]
        })
        .collect();
    assert_eq!(keys.len(), usize::from(STRIPES) * 2);
}

#[test]
fn namespace_isolation_both_halves() {
    // PRESERVE: the same target in the same namespace gives the same keys, so two publishers of one object conflict.
    let a1 = publication_keys(&target(&NS_A, 3), 5).unwrap();
    let a2 = publication_keys(&target(&NS_A, 3), 5).unwrap();
    assert_eq!(a1, a2);
    // DENY: the same bucket, key, generation and stripe in another namespace touch none of those keys (INV-MD-04).
    let b = publication_keys(&target(&NS_B, 3), 5).unwrap();
    for (name, ka) in all(&a1) {
        for (_, kb) in all(&b) {
            assert_ne!(ka, kb, "{name} shared across namespaces");
        }
        let (h, _) = validate_key(ka).unwrap();
        assert_eq!(h.namespace, Some(NS_A));
    }
    for (_, kb) in all(&b) {
        assert_eq!(validate_key(kb).unwrap().0.namespace, Some(NS_B));
    }
}

#[test]
fn bad_targets_are_refused() {
    assert_eq!(
        publication_keys(&target(&NS_A, 1), STRIPES).unwrap_err(),
        MdCodecError::KeyMalformed("policy stripe outside 0..S")
    );
    let zero = [0u8; 16];
    for t in [
        PublicationTarget {
            bucket: &zero,
            ..target(&NS_A, 1)
        },
        PublicationTarget {
            generation: &zero,
            ..target(&NS_A, 1)
        },
        PublicationTarget {
            namespace: &zero,
            ..target(&NS_A, 1)
        },
        PublicationTarget {
            tenant: &zero,
            ..target(&NS_A, 1)
        },
    ] {
        assert!(matches!(
            publication_keys(&t, 0),
            Err(MdCodecError::KeyMalformed(_))
        ));
    }
}
