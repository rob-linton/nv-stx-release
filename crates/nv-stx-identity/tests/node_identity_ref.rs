//! The `MK` rotation record (SEAM-13 §3.5; SEAM-19 record `0x8010 NodeIdentityRef` payload v1) and the key store's
//! rotation half (`replace`, `destroy`).
//!
//! Oracle: `tests/vectors/node-identity-ref-v1.txt`, written by the independent reference
//! `tools/fixture-ref/node_identity_ref_ref.py` from the CDDL, never from this codec. Every valid case decodes,
//! verifies under `mk_spki` to the listed fields and re-encodes byte for byte; every invalid case is refused in its
//! class. Each refusal class is paired with accepted cases (deny and allow halves).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use nv_stx_identity::floors::FloorError;
use nv_stx_identity::keystore::{FileKeyStore, KeyStoreError, ServiceKeyStore};
use nv_stx_identity::node::NodeFingerprint;
use nv_stx_identity::node_ref::{
    NodeIdentityRef, PAYLOAD_VERSION, PriorIdentity, RECORD_TYPE, RotationReason, history_digest,
};
use nv_stx_types::generation::KeyEpoch;

const VECTORS: &str = include_str!("vectors/node-identity-ref-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[derive(Default)]
struct Case {
    name: String,
    sig: Vec<u8>,
    bytes: Vec<u8>,
    version: u16,
    expect: String,
}

fn header(key: &str) -> String {
    VECTORS
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")))
        .unwrap()
        .to_string()
}

fn cases() -> Vec<Case> {
    let mut out: Vec<Case> = Vec::new();
    for line in VECTORS.lines() {
        if let Some(n) = line.strip_prefix("[case ") {
            out.push(Case {
                name: n.trim_end_matches(']').to_string(),
                ..Case::default()
            });
        } else if let Some(s) = line.strip_prefix("sig=") {
            out.last_mut().unwrap().sig = unhex(s);
        } else if let Some(b) = line.strip_prefix("bytes=") {
            out.last_mut().unwrap().bytes = unhex(b);
        } else if let Some(v) = line.strip_prefix("payload_version=") {
            out.last_mut().unwrap().version = v.parse().unwrap();
        } else if let Some(e) = line.strip_prefix("expect=") {
            out.last_mut().unwrap().expect = e.to_string();
        } else {
            assert!(
                line.starts_with('#')
                    || line.starts_with("mk_spki=")
                    || line.starts_with("history"),
                "unexpected vectors line: {line}"
            );
        }
    }
    out
}

fn field<'a>(expect: &'a str, key: &str) -> &'a str {
    expect
        .split(' ')
        .find_map(|kv| kv.strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("no {key} in {expect}"))
}

/// The refusal class of a decode `Damaged` reason.
fn class(why: &str) -> &'static str {
    if why.contains("payload_version") {
        "version"
    } else if why.contains("nvstx-dcbor-v1") {
        "cbor"
    } else if why.contains("unknown 0x8010") || why.contains("key is not a uint") {
        "key"
    } else {
        "field"
    }
}

#[test]
fn every_vector_decodes_verifies_or_is_refused_in_its_class() {
    let spki = unhex(&header("mk_spki"));
    let all = cases();
    assert_eq!(all.len(), 56, "the reference writes 56 cases");
    let (mut oks, mut errs) = (0, 0);
    for c in all {
        let got = NodeIdentityRef::decode(&c.bytes, c.version).and_then(|s| s.verify(&spki));
        if c.expect.starts_with("ok") {
            oks += 1;
            let v = got.unwrap_or_else(|e| panic!("{}: refused: {e}", c.name));
            let r = &v.record;
            assert_eq!(
                hex(r.node_id.as_bytes()),
                field(&c.expect, "node_id"),
                "{}",
                c.name
            );
            assert_eq!(r.key_epoch.get().to_string(), field(&c.expect, "key_epoch"));
            assert_eq!(
                hex(r.mk_fingerprint.as_bytes()),
                field(&c.expect, "mk_fingerprint")
            );
            assert_eq!(r.reason.code().to_string(), field(&c.expect, "reason"));
            assert_eq!(r.issued_at_ms.to_string(), field(&c.expect, "issued_at_ms"));
            match &r.prior {
                None => {
                    assert_eq!(field(&c.expect, "prior"), "none");
                    assert!(v.carried.is_none());
                }
                Some(p) => {
                    assert_eq!(
                        p.key_epoch.get().to_string(),
                        field(&c.expect, "prior_key_epoch")
                    );
                    assert_eq!(
                        hex(p.mk_fingerprint.as_bytes()),
                        field(&c.expect, "prior_fingerprint")
                    );
                    assert_eq!(
                        hex(&p.prior_history_sha256),
                        field(&c.expect, "prior_history")
                    );
                    let carried = v.carried.as_ref().unwrap();
                    assert_eq!(carried.key_epoch, p.key_epoch);
                    assert_eq!(carried.mk_fingerprint, p.mk_fingerprint);
                    assert_eq!(carried.node_id, r.node_id);
                }
            }
            // re-encodes byte for byte
            let sig: [u8; 64] = c.sig.as_slice().try_into().unwrap();
            assert_eq!(
                r.encode_with_signature(&sig).unwrap(),
                c.bytes,
                "{}",
                c.name
            );
        } else {
            errs += 1;
            let want = field(&c.expect, "class");
            let decoded = NodeIdentityRef::decode(&c.bytes, c.version);
            if want == "sig" {
                // decodes, refused only by verify
                let s = decoded.unwrap_or_else(|e| panic!("{}: refused at decode: {e}", c.name));
                assert!(
                    matches!(s.verify(&spki), Err(FloorError::Damaged(_))),
                    "{}: verified",
                    c.name
                );
            } else {
                match decoded {
                    Err(FloorError::Damaged(why)) => {
                        assert_eq!(class(why), want, "{}: {why}", c.name);
                    }
                    other => panic!("{}: expected {want}, got {other:?}", c.name),
                }
            }
        }
    }
    assert_eq!((oks, errs), (4, 52));
}

#[test]
fn the_history_digest_matches_the_reference() {
    let line = header("history");
    let (frames, digest) = line.split_once(" digest=").unwrap();
    let frames: Vec<(u64, Vec<u8>)> = frames
        .split(',')
        .map(|f| {
            let (s, p) = f.split_once(':').unwrap();
            (s.parse().unwrap(), unhex(p))
        })
        .collect();
    let got = history_digest(frames.iter().map(|(s, p)| (*s, p.as_slice()))).unwrap();
    assert_eq!(hex(&got), digest);
    // order and sequence numbers are bound: swapped frames or another seq give another digest
    let swapped = history_digest(frames.iter().rev().map(|(s, p)| (*s, p.as_slice()))).unwrap();
    assert_ne!(swapped, got);
    let reseq = history_digest(frames.iter().map(|(s, p)| (s + 1, p.as_slice()))).unwrap();
    assert_ne!(reseq, got);
    assert_eq!(
        hex(&history_digest(std::iter::empty()).unwrap()),
        header("history_empty_digest")
    );
}

#[test]
fn constants_are_the_registry_values() {
    assert_eq!(RECORD_TYPE, 0x8010);
    assert_eq!(PAYLOAD_VERSION, 1);
}

/// A key store in a fresh directory, removed when dropped.
struct Scratch(std::path::PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn store(tag: &str) -> (Scratch, FileKeyStore) {
    let d = std::env::temp_dir().join(format!("nvstx-node-ref-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let ks = FileKeyStore::create(&d).unwrap();
    (Scratch(d), ks)
}

/// A recovery rotation record for the key `name` of `ks` (the carried floors come from the vectors' valid case).
fn rotation_for(ks: &FileKeyStore, name: &str) -> NodeIdentityRef {
    let spki = unhex(&header("mk_spki"));
    let v = NodeIdentityRef::decode(&case("v-recovery").bytes, 1)
        .unwrap()
        .verify(&spki)
        .unwrap();
    // the vector's carried floors (node, key epoch 1) under a fresh key of this store
    let prior: PriorIdentity = v.record.prior.unwrap();
    let node_id = v.record.node_id;
    NodeIdentityRef {
        node_id,
        key_epoch: KeyEpoch::new(2).unwrap(),
        mk_fingerprint: NodeFingerprint::compute(
            node_id.as_bytes(),
            &ks.public_key_spki(name).unwrap(),
        )
        .unwrap(),
        reason: RotationReason::Recovery,
        prior: Some(prior),
        issued_at_ms: 5,
    }
}

fn case(name: &str) -> Case {
    cases().into_iter().find(|c| c.name == name).unwrap()
}

#[test]
fn sign_round_trips_under_the_new_key_and_refuses_another_key() {
    let (_d, ks) = store("sign");
    ks.generate("mk-next").unwrap();
    ks.generate("mk").unwrap();
    let rec = rotation_for(&ks, "mk-next");
    // allow: signed by the key it names, verified under that key's SPKI
    let bytes = rec.sign(&ks, "mk-next").unwrap();
    let v = NodeIdentityRef::decode(&bytes, 1)
        .unwrap()
        .verify(&ks.public_key_spki("mk-next").unwrap())
        .unwrap();
    assert_eq!(v.record, rec);
    // deny: verified under another key (the old MK) it does not name
    assert!(matches!(
        NodeIdentityRef::decode(&bytes, 1)
            .unwrap()
            .verify(&ks.public_key_spki("mk").unwrap()),
        Err(FloorError::Damaged(_))
    ));
    // deny: a record never names one key and carries another's signature
    assert!(matches!(
        rec.sign(&ks, "mk"),
        Err(FloorError::Damaged(
            "the signing key is not the record's MK"
        ))
    ));
}

#[test]
fn replace_moves_the_staging_key_over_the_old_one_atomically() {
    let (_d, ks) = store("replace");
    let old = ks.generate("mk").unwrap();
    let new = ks.generate("mk-next").unwrap();
    assert_ne!(old, new);
    // allow: the staging key becomes "mk", the old key is gone, the staging name is free
    ks.replace("mk-next", "mk").unwrap();
    assert_eq!(ks.public_key_spki("mk").unwrap(), new);
    assert!(matches!(
        ks.public_key_spki("mk-next"),
        Err(KeyStoreError::NotFound)
    ));
    // deny: a missing staging key replaces nothing, and "mk" stays
    assert!(matches!(
        ks.replace("mk-next", "mk"),
        Err(KeyStoreError::NotFound)
    ));
    assert_eq!(ks.public_key_spki("mk").unwrap(), new);
    // deny: a key onto itself, and bad names
    assert!(matches!(
        ks.replace("mk", "mk"),
        Err(KeyStoreError::BadName)
    ));
    assert!(matches!(
        ks.replace("mk", "../mk"),
        Err(KeyStoreError::BadName)
    ));
}

#[test]
fn replace_refuses_a_staging_file_the_store_would_not_read() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, ks) = store("insecure");
    let old = ks.generate("mk").unwrap();
    ks.generate("mk-next").unwrap();
    let p = nv_stx_identity::keystore::key_path(&ks, "mk-next");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    // deny: a non-private staging key never becomes the MK
    assert!(matches!(
        ks.replace("mk-next", "mk"),
        Err(KeyStoreError::Insecure(_))
    ));
    assert_eq!(ks.public_key_spki("mk").unwrap(), old);
    // a garbage staging file neither
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&p, b"not a key").unwrap();
    assert!(matches!(
        ks.replace("mk-next", "mk"),
        Err(KeyStoreError::Malformed)
    ));
    assert_eq!(ks.public_key_spki("mk").unwrap(), old);
}

#[test]
fn destroy_removes_one_key_and_only_that_key() {
    let (_d, ks) = store("destroy");
    let mk = ks.generate("mk").unwrap();
    ks.generate("mk-next").unwrap();
    ks.destroy("mk-next").unwrap();
    assert!(matches!(
        ks.public_key_spki("mk-next"),
        Err(KeyStoreError::NotFound)
    ));
    assert_eq!(ks.public_key_spki("mk").unwrap(), mk);
    assert!(matches!(
        ks.destroy("mk-next"),
        Err(KeyStoreError::NotFound)
    ));
    assert!(matches!(ks.destroy("../mk"), Err(KeyStoreError::BadName)));
    // a destroyed name can be generated again
    ks.generate("mk-next").unwrap();
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
