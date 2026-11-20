//! S5.8 slice 1 part D: `read_ingress_group` over the TEST-ONLY in-memory `MetadataAuthority` of `bucket_admin::tests`
//! (never integration evidence, INV-MD-46), CP-019's own value reader. nv-stx5's SEAM-03 ruling of 15 November 2026,
//! item 3.
//!
//! - ALLOW: a seeded group reads back field for field with its `record_revision`, in one read-only transaction; each of
//!   two groups reads as its own; an absent group is `Ok(None)`.
//! - DENY: a scope of any other purpose is `MD_SCOPE_VIOLATION` before any transaction or read; a stored body naming
//!   another group, and a value that does not decode, fail the read (never `None`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::time::{Duration, Instant};

use super::*;
use crate::bucket_admin::tests::{Mem, block_on, code, scope as ns_scope};
use nv_stx_errors::Deadline;
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::DomainClass;
use nv_stx_metadata::records::ingress_group::{
    EndpointRoutes, FAMILY_INGRESS_GROUP, FrontendMode, FrontendSpec, INGRESS_GROUP_SCHEMA_ID,
    INGRESS_GROUP_SCHEMA_VERSION, MemberDesired, MemberNet, ProxyProtocol, RouteAlias, WeightMode,
    encode_ingress_group_record,
};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::PrincipalId;

const G1: [u8; 16] = [0x1B; 16];
const G2: [u8; 16] = [0x2B; 16];

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}

fn ig_scope() -> MetadataScope {
    MetadataScope::for_test_ingress_groups(deadline())
}

fn gid(g: [u8; 16]) -> IngressGroupId {
    IngressGroupId::from_bytes(g).unwrap()
}

/// A group of id `g` with one endpoint, two members (one draining) and one frontend.
pub(crate) fn group(g: [u8; 16], revision: u64) -> IngressGroup {
    IngressGroup {
        schema_version: 1,
        group_id: g.to_vec(),
        revision,
        endpoints: vec![EndpointRoutes {
            endpoint_id: vec![0xE1; 16],
            aliases: vec![RouteAlias {
                name: "s3.example.com".into(),
                virtual_hosted: true,
            }],
        }],
        members: vec![
            MemberNet {
                name: "m_a1".into(),
                node_id: vec![0xA1; 16],
                s3: "198.51.100.11:9000".into(),
                s3_proxied: "198.51.100.11:9001".into(),
                readiness_port: 7444,
                weight: 100,
                desired: MemberDesired::Serve as u32,
            },
            MemberNet {
                name: "m_a2".into(),
                node_id: vec![0xA2; 16],
                s3: "198.51.100.12:9000".into(),
                s3_proxied: String::new(),
                readiness_port: 7444,
                weight: 50,
                desired: MemberDesired::Drain as u32,
            },
        ],
        weights: WeightMode::Capacity as u32,
        slow_start_s: 60,
        proxy_protocol: ProxyProtocol::V2 as u32,
        frontends: vec![FrontendSpec {
            frontend_id: "fe-01".into(),
            mode: FrontendMode::Managed as u32,
            vips: vec!["203.0.113.10:443".into()],
        }],
        drain_bound_s: 120,
    }
}

/// Stores `body` under group `g`'s key at `record_revision` `rev`, through MD's own encoder (the body checked against
/// the key).
fn seed(mem: &Mem, g: [u8; 16], body: &IngressGroup, rev: u64) {
    let key = ingress_group_key(&g).unwrap();
    mem.insert_value(
        key.clone(),
        encode_ingress_group_record(&key, body, rev).unwrap(),
    );
}

/// Stores `body` under group `g`'s key with no body-to-key check: a value no CP-019 writer would store.
fn plant_raw(mem: &Mem, g: [u8; 16], body: &IngressGroup) {
    let key = ingress_group_key(&g).unwrap();
    let mut b = Vec::new();
    nv_stx_metadata::authority::Record::encode_body(body, &mut b).unwrap();
    let header = ValueHeader {
        domain: DomainClass::Infrastructure,
        family: FAMILY_INGRESS_GROUP,
        protection: ValueProtection::None,
        schema_id: INGRESS_GROUP_SCHEMA_ID,
        schema_version: INGRESS_GROUP_SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    mem.insert_value(key, encode_value(&kh, &header, &b).unwrap());
}

#[test]
fn s58_a_seeded_group_reads_back_field_for_field_with_its_revision() {
    let mem = Mem::default();
    seed(&mem, G1, &group(G1, 7), 3);
    seed(&mem, G2, &group(G2, 9), 5);
    let before = mem.snapshot();
    let begins = mem.begins();
    let (body, rev) = block_on(read_ingress_group(&mem, &ig_scope(), gid(G1)))
        .unwrap()
        .unwrap();
    assert_eq!(body, group(G1, 7), "field for field");
    assert_eq!(rev, 3, "the stored record_revision");
    assert_eq!(mem.begins(), begins + 1, "one transaction");
    assert_eq!(mem.reads(), 1, "one point get");
    // PRESERVE: the other group reads as its own
    let (body, rev) = block_on(read_ingress_group(&mem, &ig_scope(), gid(G2)))
        .unwrap()
        .unwrap();
    assert_eq!((body, rev), (group(G2, 9), 5));
    // read only: nothing written
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn s58_an_absent_group_is_none_never_an_error() {
    let mem = Mem::default();
    seed(&mem, G1, &group(G1, 7), 3);
    assert_eq!(
        block_on(read_ingress_group(&mem, &ig_scope(), gid([0x3B; 16]))).unwrap(),
        None
    );
}

#[test]
fn s58_a_scope_of_any_other_purpose_is_refused_before_a_read() {
    let mem = Mem::default();
    seed(&mem, G1, &group(G1, 7), 3);
    let others = [
        MetadataScope::for_test_role_binding_read(
            PrincipalId::from_bytes([0xA1; 16]).unwrap(),
            deadline(),
        ),
        MetadataScope::for_test_cluster_session_read(deadline()),
        ns_scope(2, 1, None),
    ];
    for s in &others {
        assert_eq!(
            code(block_on(read_ingress_group(&mem, s, gid(G1)))),
            nv_stx_errors::md::MD_SCOPE_VIOLATION,
            "{:?}",
            s.purpose()
        );
    }
    assert_eq!(mem.begins(), 0, "no transaction began");
    assert_eq!(mem.reads(), 0, "nothing was read");
}

#[test]
fn s58_a_body_naming_another_group_or_an_undecodable_value_fails_the_read() {
    let mem = Mem::default();
    // R9: G2's body stored under G1's key
    plant_raw(&mem, G1, &group(G2, 7));
    assert!(block_on(read_ingress_group(&mem, &ig_scope(), gid(G1))).is_err());
    // a value that does not decode is the read's error, never absent
    mem.insert_value(ingress_group_key(&G1).unwrap(), vec![0xFF; 3]);
    assert!(block_on(read_ingress_group(&mem, &ig_scope(), gid(G1))).is_err());
    // PRESERVE: G1's own body under its key reads
    plant_raw(&mem, G1, &group(G1, 7));
    assert!(
        block_on(read_ingress_group(&mem, &ig_scope(), gid(G1)))
            .unwrap()
            .is_some()
    );
}
