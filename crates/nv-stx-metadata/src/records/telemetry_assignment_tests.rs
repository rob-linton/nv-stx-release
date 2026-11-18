//! S4.21 5a: the TelemetryAssignment `0x11` body and key against the golden fixtures of
//! `tools/fixture-ref/md_assignment_bodies.py` (an independent encoder): every `ok-ta-*` decodes to the value built here
//! and re-encodes byte for byte; every other `ta-*` (a zero generation, kind 0 or 3, index 65536, a short or zero
//! node, no producer_id, a repeated (node, kind, index), a repeated producer_id, an unknown field) is refused.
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

const DIR: &str = "../../schemas/records/md/fixtures/assignment-bodies/v1";

/// `(name, bytes)` of every `ta-` and `ok-ta-` fixture, by name.
fn fixtures() -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(DIR);
    let mut out: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("ta-") || n.starts_with("ok-ta-"))
        .map(|n| {
            let hex = std::fs::read_to_string(dir.join(&n)).unwrap();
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

fn node(b: u8) -> NodeId {
    NodeId::from_bytes([b; 16]).unwrap()
}

fn producer(b: u8) -> ProducerId {
    ProducerId::from_bytes([b; 16]).unwrap()
}

/// The method-7 golden's producer: lb node 0x4C, LbRelay, index 7, ProducerId 0x4D.
fn lb7() -> Producer {
    Producer::new(&node(0x4C), 1, 7, &producer(0x4D))
}

#[test]
fn the_goldens_decode_to_the_built_values_and_every_negative_is_refused() {
    let want = |name: &str| match name {
        "ok-ta-lb-index-7.hex" => TelemetryAssignment {
            assignment_generation: 1,
            producers: vec![lb7()],
        },
        "ok-ta-lb-and-worker-g4.hex" => TelemetryAssignment {
            assignment_generation: 4,
            producers: vec![lb7(), Producer::new(&node(0x3A), 2, 0, &producer(0x5E))],
        },
        "ok-ta-no-producers.hex" => TelemetryAssignment {
            assignment_generation: 2,
            producers: Vec::new(),
        },
        other => panic!("no built value for {other}"),
    };
    let (mut ok, mut refused) = (0, 0);
    for (name, bytes) in fixtures() {
        if name.starts_with("ok-") {
            let body: TelemetryAssignment = decode_body(&bytes).expect(&name);
            assert_eq!(body, want(&name), "{name}");
            assert_eq!(encode_body(&body).unwrap(), bytes, "{name}: byte for byte");
            ok += 1;
        } else {
            // DENY: the reader refuses the bytes, and a writer never stores the value they decode to
            assert!(
                decode_body::<TelemetryAssignment>(&bytes).is_err(),
                "{name} decoded"
            );
            if let Ok(v) = <TelemetryAssignment as prost::Message>::decode(bytes.as_slice())
                && v.check().is_err()
            {
                assert!(encode_body(&v).is_err(), "{name} encoded");
            }
            refused += 1;
        }
    }
    // non-vacuity: the fixture set is the reference's
    assert_eq!((ok, refused), (3, 10));
}

#[test]
fn the_producer_list_is_bounded_at_4096() {
    let at = |n: usize| TelemetryAssignment {
        assignment_generation: 1,
        producers: (0..n)
            .map(|i| {
                let i = u16::try_from(i).unwrap();
                let mut id = [0x70; 16];
                id[..2].copy_from_slice(&i.to_be_bytes());
                Producer::new(&node(0x4C), 1, i, &ProducerId::from_bytes(id).unwrap())
            })
            .collect(),
    };
    assert!(encode_body(&at(MAX_PRODUCERS)).is_ok());
    // DENY: one producer past the bound
    assert!(encode_body(&at(MAX_PRODUCERS + 1)).is_err());
}

#[test]
fn the_key_and_the_stored_value_round_trip() {
    let id = TelemetryAssignmentKey {
        site_rack: b"site-a/rack-1".to_vec(),
        shard: ShardId::from_bytes([0x5D; 16]).unwrap(),
    };
    let k = id.encode().unwrap();
    assert_eq!(&k[..3], &[0x01, 0x10, FAMILY_TELEMETRY_ASSIGNMENT]);
    assert!(k.starts_with(&telemetry_assignment_prefix()));
    assert_eq!(TelemetryAssignmentKey::decode(&k).unwrap(), id);
    let body = TelemetryAssignment {
        assignment_generation: 2,
        producers: vec![lb7()],
    };
    let v = encode_telemetry_assignment(&k, &body).unwrap();
    assert_eq!(
        decode_telemetry_assignment(&k, &v).unwrap(),
        (id, body.clone())
    );
    assert_eq!(
        body.producers[0].parts(),
        Some((node(0x4C), 1, 7, producer(0x4D)))
    );
    // DENY: an empty or over-long site/rack, a zero shard, another family
    for site_rack in [Vec::new(), vec![b'r'; MAX_SITE_RACK_LEN + 1]] {
        let bad_id = TelemetryAssignmentKey {
            site_rack,
            shard: ShardId::from_bytes([0x5D; 16]).unwrap(),
        };
        assert!(bad_id.encode().is_err());
    }
    let mut zero = k.clone();
    let n = zero.len();
    zero[n - 16..].fill(0);
    assert!(TelemetryAssignmentKey::decode(&zero).is_err());
    let mut fam = k.clone();
    fam[2] = 0x0E;
    assert!(encode_telemetry_assignment(&fam, &body).is_err());
    assert!(decode_telemetry_assignment(&fam, &v).is_err());
}
