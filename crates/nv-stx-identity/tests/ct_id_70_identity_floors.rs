//! CT-ID-70 (SEAM-13 §3.3; the unit and golden half of CT-ID-15): the `IdentityFloors` payload v1 codec and the
//! no-decrease rules.
//!
//! Oracle: `tests/vectors/identity-floors-v1.txt`, written by the independent reference
//! `tools/fixture-ref/identity_floors_ref.py` from the CDDL, never from this codec. Every valid case decodes to the
//! listed fields and re-encodes byte for byte; every invalid case is refused in its class. The rules are tested in both
//! halves: each refused decrease is paired with the legitimate increase of the same field, which is accepted.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code; clippy.toml's allow-in-tests covers only #[test] bodies

use nv_stx_config::devmode::NodeMode;
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::floors::{
    FloorError, FloorField, IdentityFloors, PAYLOAD_VERSION, RECORD_TYPE, check_mode, check_step,
    encode_next,
};
use nv_stx_identity::node::NodeFingerprint;
use nv_stx_types::generation::{
    AdmissionGeneration, DevelopmentEpoch, KeyEpoch, RevocationFeedGeneration,
    TrustBundleGeneration,
};
use nv_stx_types::id::{ClusterId, NodeId};
use nv_stx_types::topology::ServiceRole;

const VECTORS: &str = include_str!("vectors/identity-floors-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

struct Case {
    name: String,
    bytes: Vec<u8>,
    version: u16,
    expect: String,
}

fn mac_key() -> [u8; 32] {
    let line = VECTORS
        .lines()
        .find_map(|l| l.strip_prefix("mac_key="))
        .unwrap();
    unhex(line).try_into().unwrap()
}

fn cases() -> Vec<Case> {
    let mut out: Vec<Case> = Vec::new();
    for line in VECTORS.lines() {
        if let Some(n) = line.strip_prefix("[case ") {
            out.push(Case {
                name: n.trim_end_matches(']').to_string(),
                bytes: Vec::new(),
                version: 0,
                expect: String::new(),
            });
        } else if let Some(b) = line.strip_prefix("bytes=") {
            out.last_mut().unwrap().bytes = unhex(b);
        } else if let Some(v) = line.strip_prefix("payload_version=") {
            out.last_mut().unwrap().version = v.parse().unwrap();
        } else if let Some(e) = line.strip_prefix("expect=") {
            out.last_mut().unwrap().expect = e.to_string();
        } else {
            assert!(
                line.starts_with('#') || line.starts_with("mac_key="),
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

/// The refusal class of a `Damaged` reason, by the codec's own rule order.
fn class(e: &FloorError) -> &'static str {
    match e {
        FloorError::Damaged("payload_version is not 1") => "version",
        FloorError::Damaged("not one nvstx-dcbor-v1 item") => "cbor",
        FloorError::Damaged("an unknown key" | "a key is not a uint") => "key",
        FloorError::Damaged("floor_mac does not verify") => "mac",
        FloorError::Damaged(_) => "field",
        other => panic!("decode raised a non-Damaged error: {other:?}"),
    }
}

fn opt(s: &str) -> Option<u64> {
    (s != "none").then(|| s.parse().unwrap())
}

#[test]
fn ct_id_70_vectors_cover_both_halves() {
    let all = cases();
    let ok = all.iter().filter(|c| c.expect.starts_with("ok")).count();
    assert!(ok >= 6, "{ok} valid cases");
    for cls in ["version", "cbor", "key", "field", "mac"] {
        assert!(
            all.iter().any(|c| c.expect == format!("err class={cls}")),
            "no {cls} negative"
        );
    }
    assert_eq!(all.len(), 45);
    assert_eq!((RECORD_TYPE, PAYLOAD_VERSION), (0x8013, 1));
}

#[test]
fn ct_id_70_reference_floors_decode_and_reencode() {
    let key = mac_key();
    for c in cases().iter().filter(|c| c.expect.starts_with("ok")) {
        let f = IdentityFloors::decode(&c.bytes, c.version, &key)
            .unwrap_or_else(|e| panic!("{}: {e}", c.name));
        let e = &c.expect;
        assert_eq!(
            f.node_id.as_bytes().to_vec(),
            unhex(field(e, "node_id")),
            "{}",
            c.name
        );
        match field(e, "cluster_id") {
            "none" => assert!(f.cluster_id.is_none()),
            hex => assert_eq!(f.cluster_id.unwrap().as_bytes().to_vec(), unhex(hex)),
        }
        assert_eq!(f.key_epoch.get().to_string(), field(e, "key_epoch"));
        assert_eq!(
            f.mk_fingerprint.as_bytes().to_vec(),
            unhex(field(e, "mk_fingerprint"))
        );
        assert_eq!(
            f.development_epoch.get().to_string(),
            field(e, "development_epoch")
        );
        assert_eq!(f.mode.code().to_string(), field(e, "mode"));
        assert_eq!(
            f.trust_bundle_generation.map(|g| g.get()),
            opt(field(e, "trust_bundle"))
        );
        assert_eq!(
            f.revocation_feed_generation.map(|g| g.get()),
            opt(field(e, "revocation_feed"))
        );
        let roles: Vec<String> = f
            .roles()
            .map(|(r, g)| format!("{}:{}", r.code(), g.get()))
            .collect();
        let roles = if roles.is_empty() {
            "none".to_string()
        } else {
            roles.join(",")
        };
        assert_eq!(roles, field(e, "roles"), "{}", c.name);
        // re-encoding reproduces the reference bytes exactly, MAC included
        assert_eq!(f.encode(&key).unwrap(), c.bytes, "{}", c.name);
    }
}

#[test]
fn ct_id_70_reference_negatives_are_refused() {
    let key = mac_key();
    let mut n = 0;
    for c in cases().iter().filter(|c| c.expect.starts_with("err")) {
        let want = c.expect.strip_prefix("err class=").unwrap();
        let e = IdentityFloors::decode(&c.bytes, c.version, &key)
            .expect_err(&format!("{} decoded", c.name));
        assert_eq!(class(&e), want, "{}: {e}", c.name);
        // a damaged payload carries no ID code: it is not a rollback
        assert_eq!(e.code(), None, "{}", c.name);
        n += 1;
    }
    assert!(n >= 30);
}

#[test]
fn ct_id_70_mac_binds_the_key() {
    // PRESERVE: the same floors verify under the key that sealed them. DENY: another key is refused.
    let f = base();
    let a = [7u8; 32];
    let b = [8u8; 32];
    let bytes = f.encode(&a).unwrap();
    assert_eq!(IdentityFloors::decode(&bytes, 1, &a).unwrap(), f);
    assert_eq!(
        IdentityFloors::decode(&bytes, 1, &b).unwrap_err(),
        FloorError::Damaged("floor_mac does not verify")
    );
}

fn base() -> IdentityFloors {
    let node = NodeId::from_bytes([0x11; 16]).unwrap();
    IdentityFloors::initial(node, NodeFingerprint::from_bytes([0x22; 32]))
}

fn g<T>(f: fn(u64) -> Option<T>, v: u64) -> T {
    f(v).unwrap()
}

/// A floors state with every field set above the minimum, so each can be lowered.
fn raised() -> IdentityFloors {
    let mut f = base();
    f.cluster_id = Some(ClusterId::from_bytes([0x33; 16]).unwrap());
    f.key_epoch = g(KeyEpoch::new, 3);
    f.mk_fingerprint = NodeFingerprint::from_bytes([0x44; 32]);
    f.development_epoch = g(DevelopmentEpoch::new, 5);
    f.trust_bundle_generation = Some(g(TrustBundleGeneration::new, 9));
    f.revocation_feed_generation = Some(g(RevocationFeedGeneration::new, 11));
    f.set_role(ServiceRole::Storage, g(AdmissionGeneration::new, 4));
    f.set_role(ServiceRole::Lb, g(AdmissionGeneration::new, 2));
    f
}

fn rollback(field: FloorField) -> FloorError {
    FloorError::Rollback { field }
}

#[test]
fn ct_id_70_step_refuses_each_decrease_and_accepts_each_increase() {
    let prev = raised();
    // unchanged is accepted
    check_step(&prev, &prev).unwrap();

    type Edit = fn(&mut IdentityFloors, bool);
    // (field, edit(next, lower?)): lower=true makes a decrease, lower=false the legitimate increase
    let edits: Vec<(FloorField, Edit)> = vec![
        (FloorField::KeyEpoch, |f, low| {
            f.key_epoch = g(KeyEpoch::new, if low { 2 } else { 4 });
            f.mk_fingerprint = NodeFingerprint::from_bytes([0x55; 32]);
        }),
        (FloorField::DevelopmentEpoch, |f, low| {
            f.development_epoch = g(DevelopmentEpoch::new, if low { 4 } else { 6 });
        }),
        (FloorField::TrustBundleGeneration, |f, low| {
            f.trust_bundle_generation =
                Some(g(TrustBundleGeneration::new, if low { 8 } else { 10 }));
        }),
        (FloorField::RevocationFeedGeneration, |f, low| {
            f.revocation_feed_generation =
                Some(g(RevocationFeedGeneration::new, if low { 10 } else { 12 }));
        }),
        (FloorField::RoleAdmission(ServiceRole::Storage), |f, low| {
            f.set_role(
                ServiceRole::Storage,
                g(AdmissionGeneration::new, if low { 3 } else { 5 }),
            );
        }),
    ];
    for (field, edit) in edits {
        let mut down = prev.clone();
        edit(&mut down, true);
        assert_eq!(
            check_step(&prev, &down),
            Err(rollback(field)),
            "{field:?} decrease"
        );
        let mut up = prev.clone();
        edit(&mut up, false);
        assert_eq!(check_step(&prev, &up), Ok(()), "{field:?} increase");
    }
}

#[test]
fn ct_id_70_step_refuses_removal_and_immutable_changes() {
    let prev = raised();
    // removals: an optional generation, a role, the cluster
    let mut n = prev.clone();
    n.trust_bundle_generation = None;
    assert_eq!(
        check_step(&prev, &n),
        Err(rollback(FloorField::TrustBundleGeneration))
    );
    let mut n = prev.clone();
    n.revocation_feed_generation = None;
    assert_eq!(
        check_step(&prev, &n),
        Err(rollback(FloorField::RevocationFeedGeneration))
    );
    let mut n = base();
    n.key_epoch = prev.key_epoch;
    n.mk_fingerprint = prev.mk_fingerprint;
    n.development_epoch = prev.development_epoch;
    n.cluster_id = prev.cluster_id;
    n.trust_bundle_generation = prev.trust_bundle_generation;
    n.revocation_feed_generation = prev.revocation_feed_generation;
    n.set_role(ServiceRole::Storage, g(AdmissionGeneration::new, 4));
    assert_eq!(
        check_step(&prev, &n),
        Err(rollback(FloorField::RoleAdmission(ServiceRole::Lb)))
    );
    let mut n = prev.clone();
    n.cluster_id = None;
    assert_eq!(check_step(&prev, &n), Err(rollback(FloorField::ClusterId)));
    // immutables
    let mut n = prev.clone();
    n.node_id = NodeId::from_bytes([0x12; 16]).unwrap();
    assert_eq!(
        check_step(&prev, &n),
        Err(FloorError::Immutable {
            field: FloorField::NodeId
        })
    );
    let mut n = prev.clone();
    n.cluster_id = Some(ClusterId::from_bytes([0x34; 16]).unwrap());
    assert_eq!(
        check_step(&prev, &n),
        Err(FloorError::Immutable {
            field: FloorField::ClusterId
        })
    );
    let mut n = prev.clone();
    n.mk_fingerprint = NodeFingerprint::from_bytes([0x66; 32]);
    assert_eq!(
        check_step(&prev, &n),
        Err(FloorError::Immutable {
            field: FloorField::MkFingerprint
        })
    );
    let mut n = prev.clone();
    n.key_epoch = g(KeyEpoch::new, 4);
    assert_eq!(
        check_step(&prev, &n),
        Err(FloorError::Immutable {
            field: FloorField::MkFingerprint
        }),
        "a new key epoch must name a new MK"
    );
    // PRESERVE: first-time sets are accepted: cluster join, a first generation, a new role, a mode change
    let first = base();
    let mut n = first.clone();
    n.cluster_id = Some(ClusterId::from_bytes([0x33; 16]).unwrap());
    n.trust_bundle_generation = Some(TrustBundleGeneration::FIRST);
    n.revocation_feed_generation = Some(RevocationFeedGeneration::FIRST);
    n.set_role(ServiceRole::Agent, AdmissionGeneration::FIRST);
    n.mode = NodeMode::EnteringDevelopment;
    assert_eq!(check_step(&first, &n), Ok(()));
}

#[test]
fn ct_id_70_mode_check_both_halves() {
    let mut f = base();
    // PRESERVE: a never-entered node (no 0x8050) matches (Production, 1)
    assert_eq!(
        check_mode(&f, NodeMode::Production, DevelopmentEpoch::FIRST),
        Ok(())
    );
    // and floors below the mode record's epoch are fine (the record moved on, the floors did not decrease)
    assert_eq!(
        check_mode(&f, NodeMode::Production, g(DevelopmentEpoch::new, 3)),
        Ok(())
    );
    // DENY: a disagreeing mode, and a floors epoch above the record's
    assert_eq!(
        check_mode(&f, NodeMode::Development, DevelopmentEpoch::FIRST),
        Err(rollback(FloorField::Mode))
    );
    f.development_epoch = g(DevelopmentEpoch::new, 2);
    assert_eq!(
        check_mode(&f, NodeMode::Production, DevelopmentEpoch::FIRST),
        Err(rollback(FloorField::DevelopmentEpoch))
    );
}

#[test]
fn ct_id_70_encode_next_writes_only_a_legitimate_change() {
    let key = [9u8; 32];
    let prev = raised();
    // nothing changed: nothing to write
    let (same, bytes) = encode_next(&prev, |_| Ok(()), &key).unwrap();
    assert_eq!((same, bytes), (prev.clone(), None));
    // a legitimate advance: bytes that decode to the new floors
    let (next, bytes) = encode_next(
        &prev,
        |f| {
            f.set_role(ServiceRole::Kms, AdmissionGeneration::FIRST);
            Ok(())
        },
        &key,
    )
    .unwrap();
    assert_eq!(
        IdentityFloors::decode(&bytes.unwrap(), 1, &key).unwrap(),
        next
    );
    assert_eq!(
        next.role(ServiceRole::Kms),
        Some(AdmissionGeneration::FIRST)
    );
    // a decrease is refused with ID_FLOOR_ROLLBACK and produces no bytes
    let e = encode_next(
        &prev,
        |f| {
            f.development_epoch = DevelopmentEpoch::FIRST;
            Ok(())
        },
        &key,
    )
    .unwrap_err();
    assert_eq!(e, rollback(FloorField::DevelopmentEpoch));
    assert_eq!(e.code(), Some(IdCode::FloorRollback));
    assert_eq!(e.code().unwrap().as_str(), "ID_FLOOR_ROLLBACK");
    // the closure's own refusal is returned unchanged
    let e = encode_next(&prev, |_| Err(FloorError::Unsupported("x")), &key).unwrap_err();
    assert_eq!(e, FloorError::Unsupported("x"));
}

#[test]
fn ct_id_70_codes() {
    assert_eq!(
        FloorError::Immutable {
            field: FloorField::NodeId
        }
        .code(),
        Some(IdCode::FloorRollback)
    );
    for e in [
        FloorError::Damaged("x"),
        FloorError::NotActivated,
        FloorError::Unsupported("x"),
        FloorError::Unavailable,
        FloorError::OutcomeUnknown,
    ] {
        assert_eq!(e.code(), None, "{e:?}");
    }
}

#[test]
fn ct_id_70_initial_matches_activation_step_3() {
    // §3.5 step 3 of SEAM-13: key_epoch 1, mode Production, development epoch 1, nothing else
    let f = base();
    assert_eq!(f.key_epoch, KeyEpoch::FIRST);
    assert_eq!(f.development_epoch, DevelopmentEpoch::FIRST);
    assert_eq!(f.mode, NodeMode::Production);
    assert!(f.cluster_id.is_none() && f.trust_bundle_generation.is_none());
    assert!(f.revocation_feed_generation.is_none() && f.roles().next().is_none());
}
