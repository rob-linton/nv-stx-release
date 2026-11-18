//! S4.21 5a: the ServiceAssignment `0x0E` body and key against the golden fixtures of
//! `tools/fixture-ref/md_assignment_bodies.py` (an independent encoder): every `ok-sa-*` decodes to the value built here
//! and re-encodes byte for byte; every other `sa-*` is refused by the reader, and its value by the writer.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::PathBuf;

use super::super::publication::{decode_body, encode_body};
use super::*;
use crate::value::{ValueHeader, encode_value};

/// `(name, bytes)` of every fixture whose name starts with `prefix`.
fn fixtures(prefix: &str) -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/md/fixtures/assignment-bodies/v1");
    let mut out: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with(prefix) || n.starts_with(&format!("ok-{prefix}")))
        .map(|n| {
            let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../schemas/records/md/fixtures/assignment-bodies/v1")
                .join(&n);
            let hex = std::fs::read_to_string(p).unwrap();
            let hex = hex.trim();
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            (n, bytes)
        })
        .collect();
    out.sort();
    out
}

fn key() -> ServiceAssignmentKey {
    ServiceAssignmentKey {
        scope: NamespaceScope {
            tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
            namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
        },
        role: DeploymentRole::Ingress,
        member: NodeId::from_bytes([0x4C; 16]).unwrap(),
    }
}

#[test]
fn the_goldens_decode_to_the_built_values_and_every_negative_is_refused() {
    let want = |name: &str| match name {
        "ok-sa-active-r3.hex" => ServiceAssignment {
            revision: 3,
            state: AssignmentState::Active.code(),
        },
        "ok-sa-draining-r1.hex" => ServiceAssignment {
            revision: 1,
            state: AssignmentState::Draining.code(),
        },
        other => panic!("no built value for {other}"),
    };
    let (mut ok, mut refused) = (0, 0);
    for (name, bytes) in fixtures("sa-") {
        if name.starts_with("ok-") {
            let body: ServiceAssignment = decode_body(&bytes).expect(&name);
            assert_eq!(body, want(&name), "{name}");
            assert_eq!(encode_body(&body).unwrap(), bytes, "{name}: byte for byte");
            ok += 1;
        } else {
            // DENY: the reader refuses the bytes, and a writer never stores the value they decode to
            assert!(
                decode_body::<ServiceAssignment>(&bytes).is_err(),
                "{name} decoded"
            );
            if let Ok(v) = <ServiceAssignment as prost::Message>::decode(bytes.as_slice())
                && v.check().is_err()
            {
                assert!(encode_body(&v).is_err(), "{name} encoded");
            }
            refused += 1;
        }
    }
    // non-vacuity: the fixture set is the reference's
    assert_eq!((ok, refused), (2, 5));
}

#[test]
fn the_key_round_trips_and_refuses_an_unknown_role_or_a_zero_id() {
    let k = key().encode().unwrap();
    let mut want = vec![0x01, 0x10, FAMILY_SERVICE_ASSIGNMENT];
    want.extend([0x11; 16]);
    want.extend([0x22; 16]);
    want.extend([0x00, 0x01]);
    want.extend([0x4C; 16]);
    assert_eq!(k, want, "01 10 0E tenant namespace role:u16 member");
    assert_eq!(ServiceAssignmentKey::decode(&k).unwrap(), key());
    assert!(k.starts_with(&service_assignment_prefix()));
    // DENY: role 0, an unlisted u8 code, a code above 255 (SEAM-11 INV-TOP-51)
    for role in [0u16, 12, 0x0101] {
        let mut bad_key = want.clone();
        bad_key[35..37].copy_from_slice(&role.to_be_bytes());
        assert!(ServiceAssignmentKey::decode(&bad_key).is_err(), "{role}");
    }
    // DENY: a zero member, a trailing byte, another infrastructure family with an equal-length tuple
    let mut zero = want.clone();
    zero[37..53].fill(0);
    assert!(ServiceAssignmentKey::decode(&zero).is_err());
    let mut long = want.clone();
    long.push(0);
    assert!(ServiceAssignmentKey::decode(&long).is_err());
    let mut other = want.clone();
    other[2] = 0x0D;
    assert!(ServiceAssignmentKey::decode(&other).is_err());
}

#[test]
fn the_stored_value_round_trips_and_its_revision_is_the_record_revision() {
    let k = key().encode().unwrap();
    let body = ServiceAssignment {
        revision: 3,
        state: AssignmentState::Active.code(),
    };
    let v = encode_service_assignment(&k, &body).unwrap();
    assert_eq!(
        decode_service_assignment(&k, &v).unwrap(),
        (key(), body.clone())
    );
    // DENY: a body whose revision is not the header's record revision
    let (kh, _) = read_header(&k).unwrap();
    let h = ValueHeader {
        domain: DomainClass::Infrastructure,
        family: FAMILY_SERVICE_ASSIGNMENT,
        protection: ValueProtection::None,
        schema_id: SERVICE_ASSIGNMENT_SCHEMA_ID,
        schema_version: SERVICE_ASSIGNMENT_SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: 4,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let skewed = encode_value(&kh, &h, &encode_body(&body).unwrap()).unwrap();
    assert!(decode_service_assignment(&k, &skewed).is_err());
    // DENY: another schema id under the family
    let mut h_other = h.clone();
    h_other.schema_id = 0x033A;
    h_other.record_revision = 3;
    let other = encode_value(&kh, &h_other, &encode_body(&body).unwrap()).unwrap();
    assert!(decode_service_assignment(&k, &other).is_err());
    // DENY: the writer refuses a body that breaks a rule, and a key of another family
    let zero = ServiceAssignment {
        revision: 0,
        state: 1,
    };
    assert!(encode_service_assignment(&k, &zero).is_err());
    let mut fam = k.clone();
    fam[2] = 0x11;
    assert!(encode_service_assignment(&fam, &body).is_err());
}
