//! The catalog document's `endpoints[].front` object (S1.23 P11) and the product door's post-signature half
//! [`Catalog::from_verified`], both halves. Every DENY departs from its ALLOW by one input. (The signature itself is
//! CP-019's `catalog_tests.rs`, over SEAM-13 `trust::verify_catalog`.)
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;

const CLUSTER: [u8; 16] = [0x31; 16];

fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
    }
}
fn endpoint(b: u8) -> EndpointId {
    EndpointId::from_bytes([b; 16]).unwrap()
}
fn profile() -> NamespaceProfileId {
    NamespaceProfileId::from_bytes([0x60; 16]).unwrap()
}

fn front() -> serde_json::Value {
    serde_json::json!({
        "alias": "s3.t1.example",
        "signing_region": "us-east-1",
        "state": "active",
        "policy_generation": 4,
    })
}

/// A complete v1 document with one endpoint row carrying `front`, and its namespace row.
fn doc() -> serde_json::Value {
    let s = scope();
    serde_json::json!({
        "schema": SCHEMA,
        "trust_domain": "prod",
        "cluster": ClusterId::from_bytes(CLUSTER).unwrap().to_text(),
        "endpoints": [{
            "endpoint": endpoint(0x45).to_text(),
            "generation": 7,
            "tenant": s.tenant.to_text(),
            "namespace": s.namespace.to_text(),
            "front": front(),
        }],
        "namespaces": [{
            "tenant": s.tenant.to_text(),
            "namespace": s.namespace.to_text(),
            "tenant_mirror": 2,
            "default_bucket_profile": "none",
            "namespace_authority": {
                "profile_id": profile().to_text(),
                "profile_version": 2,
                "trust_class": "trusted-infrastructure",
                "namespace_epoch": 3,
                "storage_format_version": 9,
                "authz_selection": "0001",
                "read_audit": "not-required",
                "storage_provider_profile_generation": 5,
            },
        }],
    })
}

fn parse(v: &serde_json::Value) -> Result<Catalog, DocumentError> {
    Catalog::parse_unsigned(&serde_json::to_vec(v).unwrap(), |_| Ok(())).map(|(c, _)| c)
}

fn refused(v: &serde_json::Value) -> DocumentError {
    parse(v).unwrap_err()
}

fn with_front(key: &str, value: serde_json::Value) -> serde_json::Value {
    let mut v = doc();
    v["endpoints"][0]["front"][key] = value;
    v
}

/// ALLOW: one `front` endpoint gives exactly its row's values and its namespace's authority values.
#[test]
fn allow_one_front_endpoint_gives_the_exact_values() {
    let cat = parse(&doc()).unwrap();
    let fronts = cat.front_endpoints();
    assert_eq!(fronts.len(), 1);
    let f = &fronts[0];
    assert_eq!(f.alias, "s3.t1.example");
    assert_eq!(f.endpoint, endpoint(0x45));
    assert_eq!(f.generation, EndpointGeneration::new(7).unwrap());
    assert_eq!(f.scope, scope());
    assert_eq!(f.signing_region, "us-east-1");
    assert_eq!(f.state, FrontState::Active);
    assert_eq!(f.policy_generation, PolicyGeneration::new(4).unwrap());
    assert_eq!(f.profile_id, profile());
    assert_eq!(f.profile_version, ProfileVersion::new(2).unwrap());
    assert_eq!(f.namespace_epoch, NamespaceEpoch::new(3).unwrap());
    assert_eq!(f.storage_format_version, NonZeroU16::new(9).unwrap());
    // the same row stays in the endpoint directory as before
    assert_eq!(
        cat.endpoints(),
        &[(endpoint(0x45), EndpointGeneration::new(7).unwrap(), scope())]
    );
    // SEAM-07 INV-S3-39: the Debug form carries the alias's length, never the host name
    assert!(!format!("{f:?}").contains("example"));
    // every state name
    for (name, state) in [
        ("pending", FrontState::Pending),
        ("active", FrontState::Active),
        ("suspended", FrontState::Suspended),
        ("retired", FrontState::Retired),
    ] {
        let cat = parse(&with_front("state", serde_json::json!(name))).unwrap();
        assert_eq!(cat.front_endpoints()[0].state, state);
    }
}

/// A document with no `front` (every earlier document) still parses, and has no front endpoint.
#[test]
fn a_document_without_front_parses_and_has_no_front_endpoint() {
    let mut v = doc();
    v["endpoints"][0]
        .as_object_mut()
        .unwrap()
        .remove("front")
        .unwrap();
    let cat = parse(&v).unwrap();
    assert!(cat.front_endpoints().is_empty());
    assert_eq!(cat.endpoints().len(), 1);
    // and an endpoint row without front still need not name a namespaces[] row (no new rule for earlier rows)
    v["namespaces"] = serde_json::json!([]);
    assert!(parse(&v).unwrap().front_endpoints().is_empty());
}

/// DENY: two rows with the same alias (distinct endpoints) refuse the document.
#[test]
fn deny_a_duplicate_alias() {
    let mut v = doc();
    let mut second = v["endpoints"][0].clone();
    second["endpoint"] = serde_json::json!(endpoint(0x46).to_text());
    v["endpoints"].as_array_mut().unwrap().push(second.clone());
    assert_eq!(
        refused(&v),
        DocumentError::Field {
            key: "endpoints[].front.alias",
            rule: "is listed twice",
        }
    );
    // PRESERVE pair: the same two rows with distinct aliases load
    v["endpoints"][1]["front"]["alias"] = serde_json::json!("s3.t2.example");
    assert_eq!(parse(&v).unwrap().front_endpoints().len(), 2);
}

/// DENY: an uppercase alias, and every other alias that is not a lowercase DNS name.
#[test]
fn deny_an_uppercase_or_invalid_alias() {
    let rule = DocumentError::Field {
        key: "endpoints[].front.alias",
        rule: "is not a lowercase DNS name (labels of 1..=63 a-z, 0-9 or -, no leading or trailing -)",
    };
    let long_label = "a".repeat(64);
    let long_name = ["a".repeat(63).as_str(); 4].join(".");
    for bad in [
        "S3.t1.example",
        "",
        ".s3.example",
        "s3.example.",
        "s3..example",
        "-s3.example",
        "s3-.example",
        "s3_t1.example",
        "s3.t1.example:443",
        "s3.ex\u{e4}mple",
        long_label.as_str(),
        long_name.as_str(),
    ] {
        assert_eq!(
            refused(&with_front("alias", serde_json::json!(bad))),
            rule,
            "{bad:?}"
        );
    }
    // PRESERVE pair: a single label, digits, an interior '-', an A-label and a 63-byte label load
    for good in [
        "localhost",
        "s3-1.t1.example",
        "xn--bcher-kva.example",
        "a".repeat(63).as_str(),
    ] {
        assert!(
            parse(&with_front("alias", serde_json::json!(good))).is_ok(),
            "{good:?}"
        );
    }
}

/// DENY: a state outside the four names.
#[test]
fn deny_an_unknown_state() {
    for bad in ["Active", "deleted", ""] {
        assert_eq!(
            refused(&with_front("state", serde_json::json!(bad))),
            DocumentError::Field {
                key: "endpoints[].front.state",
                rule: "is not one of pending, active, suspended, retired",
            }
        );
    }
}

/// DENY: a policy generation of 0.
#[test]
fn deny_policy_generation_zero() {
    assert_eq!(
        refused(&with_front("policy_generation", serde_json::json!(0))),
        DocumentError::Field {
            key: "endpoints[].front.policy_generation",
            rule: "is 0; a generation starts at 1",
        }
    );
}

/// DENY: a signing region that is empty, not printable ASCII, longer than 32 bytes or holds `/`.
#[test]
fn deny_an_invalid_signing_region() {
    for bad in [
        "",
        "us east",
        "us/east",
        "r\u{e9}gion",
        "r".repeat(33).as_str(),
    ] {
        assert_eq!(
            refused(&with_front("signing_region", serde_json::json!(bad))),
            DocumentError::Field {
                key: "endpoints[].front.signing_region",
                rule: "is not a SigV4 region (1..=32 printable ASCII bytes, no /)",
            },
            "{bad:?}"
        );
    }
}

/// DENY: a `front` with any one of its four keys missing refuses the WHOLE document as a shape error (no default, no
/// partly loaded catalog), not only that row.
#[test]
fn deny_a_missing_field_inside_front_refuses_the_whole_catalog() {
    for key in ["alias", "signing_region", "state", "policy_generation"] {
        let mut v = doc();
        v["endpoints"][0]["front"]
            .as_object_mut()
            .unwrap()
            .remove(key)
            .unwrap();
        // a second, complete row does not rescue the document
        let mut second = doc()["endpoints"][0].clone();
        second["endpoint"] = serde_json::json!(endpoint(0x46).to_text());
        second["front"]["alias"] = serde_json::json!("s3.t2.example");
        v["endpoints"].as_array_mut().unwrap().push(second);
        let e = refused(&v);
        assert!(matches!(e, DocumentError::Shape { .. }), "{key}: {e:?}");
        assert_eq!(e.rule(), "DEP_CONFIG_UNKNOWN_KEY");
    }
}

/// DENY: an unknown key inside `front` refuses the document as a shape error.
#[test]
fn deny_an_unknown_key_inside_front() {
    let e = refused(&with_front("port", serde_json::json!(443)));
    assert!(matches!(e, DocumentError::Shape { .. }), "{e:?}");
}

/// DENY: a row with `front` whose (tenant, namespace) has no `namespaces[]` row, including the same namespace ID under
/// another tenant (the whole scope is the key, SEAM-03 INV-MD-02).
#[test]
fn deny_a_front_row_naming_no_namespace_row() {
    let rule = DocumentError::Field {
        key: "endpoints[].namespace",
        rule: "a row with front names no namespaces[] row",
    };
    let mut v = doc();
    v["namespaces"] = serde_json::json!([]);
    assert_eq!(refused(&v), rule);
    let mut v = doc();
    v["endpoints"][0]["tenant"] =
        serde_json::json!(TenantId::from_bytes([0x12; 16]).unwrap().to_text());
    assert_eq!(refused(&v), rule);
}

fn verified(
    generation: u64,
    v: &serde_json::Value,
    floor: u64,
    td: &str,
    cl: &[u8; 16],
) -> Result<Catalog, DocumentError> {
    Catalog::from_verified(generation, &serde_json::to_vec(v).unwrap(), floor, td, cl)
}

/// ALLOW: the verified document of the bundle's domain and cluster at a generation not below the floor loads, with
/// its generation; the bed door leaves the generation unset.
#[test]
fn allow_from_verified_at_or_above_the_floor() {
    let at5 = verified(5, &doc(), 5, "prod", &CLUSTER).unwrap();
    assert_eq!(at5.generation(), Some(5));
    assert_eq!(at5.front_endpoints().len(), 1);
    assert_eq!(
        verified(9, &doc(), 5, "prod", &CLUSTER)
            .unwrap()
            .generation(),
        Some(9)
    );
    assert_eq!(parse(&doc()).unwrap().generation(), None);
}

/// DENY: a floor of 0, a generation below the floor, another trust domain, another cluster and ring rows, each one
/// input away from the ALLOW, with the rule names CP-019 maps to SEAM-13 codes.
#[test]
fn deny_from_verified_floor_domain_cluster_and_rings() {
    assert_eq!(
        verified(4, &doc(), 5, "prod", &CLUSTER).unwrap_err(),
        DocumentError::FloorRollback
    );
    assert_eq!(
        verified(4, &doc(), 0, "prod", &CLUSTER).unwrap_err(),
        DocumentError::FloorRollback
    );
    assert_eq!(DocumentError::FloorRollback.rule(), "ID_FLOOR_ROLLBACK");
    let e = verified(5, &doc(), 5, "dev-t1", &CLUSTER).unwrap_err();
    assert_eq!(e, DocumentError::TrustDomainMismatch);
    assert_eq!(e.rule(), "ID_TRUST_DOMAIN_MISMATCH");
    assert_eq!(
        verified(5, &doc(), 5, "prod", &[0x32; 16]).unwrap_err(),
        DocumentError::Field {
            key: "cluster",
            rule: "differs from the trust bundle's cluster",
        }
    );
    let mut with_ring = doc();
    with_ring["token_root_active"] = serde_json::json!(1);
    assert_eq!(
        verified(5, &with_ring, 5, "prod", &CLUSTER).unwrap_err(),
        DocumentError::Field {
            key: "token_root",
            rule: "ring members are not read from a signed catalog (SEAM-13 §3.19 delivery)",
        }
    );
    // a front error in a verified catalog is the same document error
    assert!(matches!(
        verified(
            5,
            &with_front("state", serde_json::json!("x")),
            5,
            "prod",
            &CLUSTER
        ),
        Err(DocumentError::Field {
            key: "endpoints[].front.state",
            ..
        })
    ));
}

/// (S4.19 slice (c), tenant `/usage`) ALLOW: a tenant's namespaces are its own `namespaces[]` rows, in file order.
/// DENY (tenancy): another tenant's row in the same document is never listed, and a tenant the document does not list
/// has none.
#[test]
fn s419c_a_tenants_namespaces_are_its_own_rows_only() {
    let mut v = doc();
    let mut second = v["namespaces"][0].clone();
    second["namespace"] = serde_json::json!(NamespaceId::from_bytes([0x23; 16]).unwrap().to_text());
    let mut foreign = v["namespaces"][0].clone();
    foreign["tenant"] = serde_json::json!(TenantId::from_bytes([0x12; 16]).unwrap().to_text());
    foreign["namespace"] =
        serde_json::json!(NamespaceId::from_bytes([0x24; 16]).unwrap().to_text());
    v["namespaces"] = serde_json::json!([v["namespaces"][0].clone(), foreign, second]);
    let cat = parse(&v).unwrap();
    assert_eq!(
        cat.tenant_namespaces(&scope().tenant),
        vec![
            scope().namespace,
            NamespaceId::from_bytes([0x23; 16]).unwrap()
        ]
    );
    assert_eq!(
        cat.tenant_namespaces(&TenantId::from_bytes([0x12; 16]).unwrap()),
        vec![NamespaceId::from_bytes([0x24; 16]).unwrap()]
    );
    assert!(
        cat.tenant_namespaces(&TenantId::from_bytes([0x13; 16]).unwrap())
            .is_empty()
    );
}

/// One `producers[]` row of node `n` at `index`, naming producer `p`.
fn producer_row(n: u8, index: u64, p: u8) -> serde_json::Value {
    serde_json::json!({
        "node": NodeId::from_bytes([n; 16]).unwrap().to_text(),
        "kind": "lb-relay",
        "index": index,
        "producer_id": ProducerId::from_bytes([p; 16]).unwrap().to_text(),
    })
}

/// (S4.20 slice 1, owner ruling Q3) ALLOW: the bed door reads `producers[]` rows and answers the exact row for
/// `(node, LbRelay, index)`, and the assignment row's scope for a node's namespace. DENY: another node, kind or index has
/// no producer; a node with no assignment for the namespace has no scope; another kind name, an index above 65535, a
/// slot or a producer listed twice, and an unknown key are refused.
#[test]
fn s420_the_bed_door_reads_producer_rows_exactly() {
    let mut v = doc();
    v["producers"] = serde_json::json!([producer_row(0x71, 0, 0x4D), producer_row(0x71, 7, 0x4E)]);
    v["assignments"] = serde_json::json!([{
        "node": NodeId::from_bytes([0x71; 16]).unwrap().to_text(),
        "tenant": scope().tenant.to_text(),
        "namespace": scope().namespace.to_text(),
    }]);
    let cat = parse(&v).unwrap();
    let node = NodeId::from_bytes([0x71; 16]).unwrap();
    let other = NodeId::from_bytes([0x72; 16]).unwrap();
    assert_eq!(
        cat.producer_of(&node, 1, 0),
        Some(ProducerId::from_bytes([0x4D; 16]).unwrap())
    );
    assert_eq!(
        cat.producer_of(&node, 1, 7),
        Some(ProducerId::from_bytes([0x4E; 16]).unwrap())
    );
    assert_eq!(cat.producer_of(&node, 1, 1), None);
    assert_eq!(cat.producer_of(&node, 2, 0), None);
    assert_eq!(cat.producer_of(&other, 1, 0), None);
    assert_eq!(cat.assigned_scope(&node, &scope().namespace), Some(scope()));
    assert_eq!(cat.assigned_scope(&other, &scope().namespace), None);
    assert_eq!(
        cat.assigned_scope(&node, &NamespaceId::from_bytes([0x23; 16]).unwrap()),
        None
    );
    // a document without the key has none
    assert_eq!(parse(&doc()).unwrap().producer_of(&node, 1, 0), None);
    let deny = |rows: serde_json::Value| {
        let mut v = doc();
        v["producers"] = rows;
        refused(&v)
    };
    let mut kind = producer_row(0x71, 0, 0x4D);
    kind["kind"] = serde_json::json!("storage-worker");
    assert_eq!(
        deny(serde_json::json!([kind])),
        DocumentError::Field {
            key: "producers[].kind",
            rule: "is not lb-relay",
        }
    );
    assert_eq!(
        deny(serde_json::json!([producer_row(0x71, 65_536, 0x4D)])),
        DocumentError::Field {
            key: "producers[].index",
            rule: "is above 65535",
        }
    );
    for twice in [
        serde_json::json!([producer_row(0x71, 0, 0x4D), producer_row(0x71, 0, 0x4E)]),
        serde_json::json!([producer_row(0x71, 0, 0x4D), producer_row(0x72, 0, 0x4D)]),
    ] {
        assert_eq!(
            deny(twice),
            DocumentError::Field {
                key: "producers[]",
                rule: "lists a producer slot or a producer twice",
            }
        );
    }
    let mut extra = producer_row(0x71, 0, 0x4D);
    extra["epoch"] = serde_json::json!(1);
    assert!(matches!(
        deny(serde_json::json!([extra])),
        DocumentError::Shape { .. }
    ));
}

/// (S4.20 slice 1, ruling 6) DENY: the product door refuses a verified catalog that carries `producers[]` rows, one
/// input away from `allow_from_verified_at_or_above_the_floor`'s ALLOW (which still loads).
#[test]
fn s420_deny_the_product_door_refuses_producer_rows() {
    let mut v = doc();
    v["producers"] = serde_json::json!([producer_row(0x71, 0, 0x4D)]);
    assert_eq!(
        verified(5, &v, 5, "prod", &CLUSTER).unwrap_err(),
        DocumentError::Field {
            key: "producers",
            rule: "is a bed-only stand-in, never read from a signed catalog (SEAM-18 assignment records)",
        }
    );
    // an empty list is no row: the PRESERVE half
    let mut empty = doc();
    empty["producers"] = serde_json::json!([]);
    assert_eq!(
        verified(5, &empty, 5, "prod", &CLUSTER)
            .unwrap()
            .generation(),
        Some(5)
    );
}

/// (S4.32 S9, DESIGN §3.8) ALLOW: `protection.ack_mode` absent (no `protection`, or an empty one) is two-sync; both
/// values parse, through the bed door and the product door alike.
#[test]
fn s432_s9_ack_mode_absent_is_two_sync_and_both_values_parse() {
    assert_eq!(parse(&doc()).unwrap().ack_mode(), AckMode::TwoSync);
    let mut empty = doc();
    empty["protection"] = serde_json::json!({});
    assert_eq!(parse(&empty).unwrap().ack_mode(), AckMode::TwoSync);
    for (name, mode) in [
        ("two-sync", AckMode::TwoSync),
        ("one-sync-holders", AckMode::OneSyncHolders),
    ] {
        let mut v = doc();
        v["protection"] = serde_json::json!({ "ack_mode": name });
        assert_eq!(parse(&v).unwrap().ack_mode(), mode, "{name}");
        assert_eq!(
            verified(5, &v, 5, "prod", &CLUSTER).unwrap().ack_mode(),
            mode,
            "{name}: the product door"
        );
        assert_eq!(mode.as_str(), name);
    }
}

/// (S4.32 S9) DENY: an unknown `protection.ack_mode` value refuses the document with its key and rule (never read as
/// the default), and an unknown key inside `protection` is a shape refusal, as every other object's.
#[test]
fn s432_s9_deny_an_unknown_ack_mode_or_protection_key() {
    // S6.23 S2: the rule names every accepted value, the new one included; near-misses of it are refused too
    for bad in [
        "one-sync",
        "Two-Sync",
        "",
        "one_sync_holders",
        "one-sync-window",
        "One-Sync-Windowed",
        "one_sync_windowed",
    ] {
        let mut v = doc();
        v["protection"] = serde_json::json!({ "ack_mode": bad });
        assert_eq!(
            refused(&v),
            DocumentError::Field {
                key: "protection.ack_mode",
                rule: "is not one of two-sync, one-sync-holders, one-sync-windowed",
            },
            "{bad:?}"
        );
    }
    let mut v = doc();
    v["protection"] = serde_json::json!({ "ack_mode": "two-sync", "gate": "open" });
    assert!(matches!(refused(&v), DocumentError::Shape { .. }));
}

/// (S6.23 S2, XO ruling (a); q172) ALLOW: `protection.ack_mode = "one-sync-windowed"` (case U, windowed single-copy
/// one-sync) parses through the bed door and the product door alike and spells back the same; the old values keep
/// their spellings; and the default (no `protection`, an empty one, or `two-sync`) stays two-sync, never the new value.
#[test]
fn s623_s2_one_sync_windowed_parses_and_the_default_stays_two_sync() {
    let mut v = doc();
    v["protection"] = serde_json::json!({ "ack_mode": "one-sync-windowed" });
    assert_eq!(parse(&v).unwrap().ack_mode(), AckMode::OneSyncWindowed);
    assert_eq!(
        verified(5, &v, 5, "prod", &CLUSTER).unwrap().ack_mode(),
        AckMode::OneSyncWindowed,
        "the product door"
    );
    assert_eq!(AckMode::OneSyncWindowed.as_str(), "one-sync-windowed");
    assert_eq!(AckMode::TwoSync.as_str(), "two-sync");
    assert_eq!(AckMode::OneSyncHolders.as_str(), "one-sync-holders");
    assert_eq!(AckMode::default(), AckMode::TwoSync);
    let mut empty = doc();
    empty["protection"] = serde_json::json!({});
    for d in [doc(), empty] {
        assert_eq!(parse(&d).unwrap().ack_mode(), AckMode::TwoSync);
        assert_eq!(
            verified(5, &d, 5, "prod", &CLUSTER).unwrap().ack_mode(),
            AckMode::TwoSync
        );
    }
}
