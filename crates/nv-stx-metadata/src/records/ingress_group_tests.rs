//! IngressGroup `0x0B` (S5.8 slice 1): the key bytes against a hand-written literal, the stored value's round trip with
//! its `record_revision`, and the refusals of a value under another group's key, another family's key or another
//! schema. The body rules are pinned by the golden cases (`tests/ct_net_ingress_group_bodies.rs`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use crate::error::MdCodecError;

const GROUP: [u8; 16] = [0x1B; 16];

fn group() -> IngressGroup {
    IngressGroup {
        schema_version: 1,
        group_id: GROUP.to_vec(),
        revision: 7,
        endpoints: vec![EndpointRoutes {
            endpoint_id: vec![0xE1; 16],
            aliases: vec![RouteAlias {
                name: "s3.example.com".into(),
                virtual_hosted: true,
            }],
        }],
        members: vec![MemberNet {
            name: "m_a1".into(),
            node_id: vec![0xA1; 16],
            s3: "198.51.100.11:9000".into(),
            s3_proxied: String::new(),
            readiness_port: 7444,
            weight: 100,
            desired: MemberDesired::Serve as u32,
        }],
        weights: WeightMode::Equal as u32,
        slow_start_s: 60,
        proxy_protocol: ProxyProtocol::Off as u32,
        frontends: vec![FrontendSpec {
            frontend_id: "fe-01".into(),
            mode: FrontendMode::Managed as u32,
            vips: vec!["203.0.113.10:443".into()],
        }],
        drain_bound_s: 120,
    }
}

#[test]
fn the_key_is_the_infrastructure_header_the_family_and_the_group_id() {
    let k = ingress_group_key(&GROUP).unwrap();
    // independent oracle: key_format 0x01, infrastructure 0x10, family 0x0B, then the id128
    let mut want = vec![0x01, 0x10, 0x0B];
    want.extend_from_slice(&GROUP);
    assert_eq!(k, want);
    crate::families::validate_key(&k).unwrap();
    assert!(ingress_group_key(&[0; 16]).is_err(), "an all-zero group id");
    assert!(group().is_stored_under(&k));
    assert!(!group().is_stored_under(&ingress_group_key(&[0x2B; 16]).unwrap()));
}

/// ALLOW: a group's value encodes under its own key and decodes back with its revision. DENY: the same bytes under
/// another group's key, a body naming another group, a key of another family or with a trailing byte.
#[test]
fn the_stored_value_round_trips_under_its_own_key_only() {
    let k = ingress_group_key(&GROUP).unwrap();
    let v = encode_ingress_group_record(&k, &group(), 3).unwrap();
    let (b, rev) = decode_ingress_group_record(&k, &v).unwrap();
    assert_eq!((b, rev), (group(), 3));

    let other = ingress_group_key(&[0x2B; 16]).unwrap();
    assert!(decode_ingress_group_record(&other, &v).is_err());
    assert!(encode_ingress_group_record(&other, &group(), 3).is_err());

    let mut tail = k.clone();
    tail.push(0);
    assert!(encode_ingress_group_record(&tail, &group(), 3).is_err());
    let time_policy = KeyBuf::infrastructure(0x0F).finish().unwrap();
    assert!(encode_ingress_group_record(&time_policy, &group(), 3).is_err());
}

/// DENY: a body that breaks a rule is never written (the writer refuses what a reader would).
#[test]
fn a_writer_never_stores_a_body_a_reader_refuses() {
    let k = ingress_group_key(&GROUP).unwrap();
    let mut g = group();
    g.revision = 0;
    assert!(matches!(
        encode_ingress_group_record(&k, &g, 1),
        Err(MdCodecError::ValueMalformed(_))
    ));
    let mut g = group();
    g.members[0].s3 = "198.51.100.011:9000".into();
    assert!(matches!(
        encode_ingress_group_record(&k, &g, 1),
        Err(MdCodecError::ValueMalformed(_))
    ));
}
