//! SEAM-03 §3.4.5 / SEAM-12 §3.9 (S5.8 slice 1; the SEAM-03 owner nv-stx5's ruling of 15 November 2026, items 1 and 2):
//! the infrastructure IngressGroup `0x0B` value body v1 (`schema_id` 0x0340) against
//! `schemas/records/net/fixtures/ingress-group-bodies/v1/cases.hex`, which `tools/fixture-ref/ingress_group_ref.py`
//! lays by hand without a protobuf library (an oracle independent of the prost mirror).
//!
//! - ALLOW: every `ok` case decodes and re-encodes byte for byte; the minimal case equals the encoding of a body built
//!   here field by field (encode == fixture), and holds the values the reference wrote.
//! - DENY: every negative is `MD_VALUE_MALFORMED`, among them a non-canonical encoding (fields out of order, a
//!   non-minimal varint, an unknown field), each bound exceeded by one, and revision 0; and the writer refuses the same
//!   bodies (`encode_body`).
//! - Non-vacuity: the case counts and the named refusals are asserted.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_metadata::MdCodecError;
use nv_stx_metadata::records::ingress_group::{
    EndpointRoutes, FrontendMode, FrontendSpec, INGRESS_GROUP_SCHEMA_ID, IngressGroup,
    MemberDesired, MemberNet, ProxyProtocol, RouteAlias, WeightMode,
};
use nv_stx_metadata::records::publication::{Body, decode_body, encode_body};
use prost::Message as _;

const CASES: &str =
    include_str!("../../../schemas/records/net/fixtures/ingress-group-bodies/v1/cases.hex");

struct Case {
    name: String,
    message: String,
    expect: String,
    bytes: Vec<u8>,
}

fn cases() -> Vec<Case> {
    CASES
        .split("\n\n")
        .filter(|b| b.contains("# name: "))
        .map(|block| {
            let field = |k: &str| {
                block
                    .lines()
                    .find_map(|l| l.strip_prefix(&format!("# {k}: ")))
                    .unwrap_or_else(|| panic!("block without {k}"))
                    .to_owned()
            };
            let hex: String = block
                .lines()
                .filter(|l| !l.starts_with('#') && *l != "-")
                .collect();
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            Case {
                name: field("name"),
                message: field("message"),
                expect: field("expect"),
                bytes,
            }
        })
        .collect()
}

/// The reference's `BASE` group, built field by field.
fn minimal() -> IngressGroup {
    let member = |n: u8, desired: MemberDesired| MemberNet {
        name: format!("m_a{n}"),
        node_id: vec![0xA0 | n; 16],
        s3: format!("198.51.100.1{n}:9000"),
        s3_proxied: String::new(),
        readiness_port: 7444,
        weight: 100,
        desired: desired as u32,
    };
    IngressGroup {
        schema_version: 1,
        group_id: vec![0x1B; 16],
        revision: 1,
        endpoints: vec![EndpointRoutes {
            endpoint_id: vec![0xE1; 16],
            aliases: vec![RouteAlias {
                name: "s3.example.com".into(),
                virtual_hosted: true,
            }],
        }],
        members: vec![
            member(1, MemberDesired::Serve),
            member(2, MemberDesired::Drain),
        ],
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
fn every_golden_case_holds() {
    assert_eq!(<IngressGroup as Body>::SCHEMA_ID, 0x0340);
    assert_eq!(INGRESS_GROUP_SCHEMA_ID, 0x0340);
    let all = cases();
    let (mut ok, mut bad) = (0, 0);
    let mut refused = Vec::new();
    for c in &all {
        assert_eq!(c.message, "IngressGroup", "{}", c.name);
        match c.expect.as_str() {
            "ok" => {
                let g: IngressGroup =
                    decode_body(&c.bytes).unwrap_or_else(|e| panic!("{} refused: {e:?}", c.name));
                assert_eq!(g.encode_to_vec(), c.bytes, "{} does not re-encode", c.name);
                assert_eq!(encode_body(&g).unwrap(), c.bytes, "{} writer bytes", c.name);
                match c.name.as_str() {
                    "group-minimal-equal" => {
                        // encode == fixture: the body built here lays exactly the reference's bytes
                        assert_eq!(encode_body(&minimal()).unwrap(), c.bytes);
                        assert_eq!(g, minimal());
                    }
                    "group-proxied-capacity" => {
                        assert_eq!(g.revision, 42);
                        assert_eq!(g.weights, WeightMode::Capacity as u32);
                        assert_eq!(g.proxy_protocol, ProxyProtocol::V2 as u32);
                        assert_eq!(g.members[1].s3_proxied, "[2001:db8::2]:9001");
                        assert_eq!(
                            g.frontends[0].vips,
                            vec!["203.0.113.10:443", "[2001:db8::10]:443"]
                        );
                        assert_eq!(g.frontends[0].mode, FrontendMode::CustomerManaged as u32);
                    }
                    "group-empty-lists" => {
                        assert!(
                            g.endpoints.is_empty()
                                && g.members.is_empty()
                                && g.frontends.is_empty()
                        );
                    }
                    "group-at-every-bound" => {
                        assert_eq!(
                            (g.endpoints.len(), g.members.len(), g.frontends.len()),
                            (256, 64, 16)
                        );
                        assert_eq!(g.endpoints[0].aliases.len(), 16);
                        assert_eq!(g.frontends[0].vips.len(), 16);
                        assert_eq!((g.revision, g.drain_bound_s), (u64::MAX, 900));
                        assert_eq!(g.members[63].desired, MemberDesired::Remove as u32);
                    }
                    other => panic!("unasserted ok case {other}"),
                }
                ok += 1;
            }
            "MD_VALUE_MALFORMED" => {
                match decode_body::<IngressGroup>(&c.bytes) {
                    Err(MdCodecError::ValueMalformed(_)) => {}
                    other => panic!("{} must be MD_VALUE_MALFORMED, got {other:?}", c.name),
                }
                // a body that decodes on the wire but breaks a rule is refused by the writer too
                if let Ok(g) = <IngressGroup as prost::Message>::decode(c.bytes.as_slice())
                    && g.encode_to_vec() == c.bytes
                {
                    assert!(encode_body(&g).is_err(), "{} written", c.name);
                }
                refused.push(c.name.clone());
                bad += 1;
            }
            other => panic!("{}: unknown expect {other}", c.name),
        }
    }
    assert_eq!((ok, bad), (4, 38));
    // the refusals the ruling names: a non-canonical encoding, a bound exceeded, revision 0
    for named in [
        "out-of-order",
        "non-minimal-varint",
        "unknown-field",
        "endpoints-257",
        "members-65",
        "frontends-17",
        "frontend-17-vips",
        "endpoint-17-aliases",
        "drain-901",
        "revision-zero",
    ] {
        assert!(refused.iter().any(|n| n == named), "{named} not refused");
    }
}

/// DENY, built here rather than read: each bound exceeded by one, and revision 0, refused by the writer; ALLOW: the
/// same body at the bound is written.
#[test]
fn the_writer_refuses_each_bound_plus_one() {
    let mut g = minimal();
    g.drain_bound_s = 900;
    encode_body(&g).unwrap();
    g.drain_bound_s = 901;
    assert!(matches!(
        encode_body(&g),
        Err(MdCodecError::ValueMalformed(_))
    ));
    let mut g = minimal();
    g.revision = 0;
    assert!(encode_body(&g).is_err());
    let mut g = minimal();
    g.frontends[0].vips = (0..16).map(|j| format!("203.0.113.{j}:443")).collect();
    encode_body(&g).unwrap();
    g.frontends[0].vips.push("203.0.113.99:443".into());
    assert!(encode_body(&g).is_err());
    let mut g = minimal();
    g.endpoints[0].aliases = (0..16)
        .map(|j| RouteAlias {
            name: format!("a{j}"),
            virtual_hosted: false,
        })
        .collect();
    encode_body(&g).unwrap();
    g.endpoints[0].aliases.push(RouteAlias {
        name: "a16".into(),
        virtual_hosted: false,
    });
    assert!(encode_body(&g).is_err());
}
