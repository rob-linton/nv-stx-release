//! CT-ID-02 (SEAM-13 §3.6; INV-ID-04, INV-ID-05): classes are fixed per key by the registry, agent digests are
//! RuntimeObserved, the node association is AdministratorAuthorized, and no upgrade path compiles (the
//! `compile_fail` doctest in `claims.rs`). WP-M0-17 task 4: the enrolled-service association fixture.
//!
//! Oracles: the seam document's §3.6 table and the registry file, each parsed independently of the Rust table.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;

use nv_stx_identity::claims::{
    Claim, ClaimClass, ClaimError, ClaimKey, ClaimSource, ClaimValue, Coverage, FIXED_KEYS,
    ServiceAssociation, SourceKind, service_association,
};

const REGISTRY: &str = include_str!("../../../schemas/records/id/claim-keys.v1.toml");
const SEAM: &str = include_str!("../../../PLANS/architecture/seams/SEAM-13-service-identity.md");

fn class_name(c: ClaimClass) -> &'static str {
    match c {
        ClaimClass::HardwareMeasured => "HardwareMeasured",
        ClaimClass::AdministratorAuthorized => "AdministratorAuthorized",
        ClaimClass::RuntimeObserved => "RuntimeObserved",
    }
}

/// `"key" = { class = "...", source = "..." }` lines of the registry.
fn registry() -> BTreeMap<String, (String, String)> {
    REGISTRY
        .lines()
        .filter(|l| l.starts_with('"'))
        .map(|l| {
            let key = l.split('"').nth(1).unwrap().to_owned();
            let field = |name: &str| {
                let rest = l.split(&format!("{name} = \"")).nth(1).unwrap();
                rest.split('"').next().unwrap().to_owned()
            };
            (key, (field("class"), field("source")))
        })
        .collect()
}

/// The §3.6 "Claim-key registry" table: key text(s) and the class word the row starts with.
fn seam_table() -> BTreeMap<String, String> {
    let start = SEAM.find("Claim-key registry (initial rows)").unwrap();
    let mut out = BTreeMap::new();
    for line in SEAM[start..].lines().skip(1) {
        if !line.starts_with("| `") {
            if !out.is_empty() {
                break;
            }
            continue;
        }
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let class = cells[2].split_whitespace().next().unwrap().to_owned();
        for key in cells[1]
            .split(',')
            .map(|k| k.trim().trim_matches('`').to_owned())
        {
            out.insert(key, class.clone());
        }
    }
    out
}

/// Document oracle: the registry file, the seam table and the Rust table agree, key for key, in both directions.
#[test]
fn ct_id_02_registry_matches_seam_table_and_code() {
    let reg = registry();
    let seam = seam_table();
    assert_eq!(seam.len(), 16, "seam table keys: {seam:?}");
    assert_eq!(
        reg.keys().collect::<Vec<_>>(),
        seam.keys().collect::<Vec<_>>(),
        "registry vs seam keys"
    );
    for (k, class) in &seam {
        assert_eq!(&reg[k].0, class, "registry class of {k}");
    }
    assert_eq!(
        FIXED_KEYS.len() + 1,
        reg.len(),
        "the Rust table covers every fixed key plus measured_boot.*"
    );
    for (text, class, source) in FIXED_KEYS {
        let (rc, rs) = &reg[text];
        assert_eq!(class_name(class), rc, "code class of {text}");
        assert_eq!(source.as_str(), rs, "code source of {text}");
        let key = ClaimKey::parse(text).unwrap();
        assert_eq!(key.text(), text);
        assert_eq!(key.class(), class);
    }
    let mb = ClaimKey::parse("measured_boot.pcr7").unwrap();
    assert_eq!(class_name(mb.class()), reg["measured_boot.*"].0);
    assert_eq!(mb.source_kind().as_str(), reg["measured_boot.*"].1);
}

/// PRESERVE: every key builds with its registry source and gets its registry class.
/// DENY: any other source is refused, so agent values never appear under a measured or administrator key; no
/// agent-sourced key is HardwareMeasured; unknown key texts are refused, never mapped to a fallback.
#[test]
fn ct_id_02_class_follows_key_and_source_is_fixed() {
    let sources = [
        ClaimSource::DeviceEvidence { format: 1 },
        ClaimSource::Collector,
        ClaimSource::Inventory { topology_gen: 1 },
        ClaimSource::Policy { policy_gen: 1 },
        ClaimSource::Agent { key_epoch: 1 },
    ];
    for (text, class, kind) in FIXED_KEYS {
        let key = ClaimKey::parse(text).unwrap();
        for s in sources {
            let r = Claim::new(key.clone(), ClaimValue::Bool(true), s, Coverage::Unknown);
            if s.kind() == kind {
                assert_eq!(r.unwrap().class(), class, "{text}");
            } else {
                assert_eq!(
                    r.err(),
                    Some(ClaimError::WrongSource),
                    "{text} from {:?}",
                    s.kind()
                );
            }
        }
        if kind == SourceKind::Agent {
            assert_ne!(
                class,
                ClaimClass::HardwareMeasured,
                "agent key {text} must never be HardwareMeasured"
            );
        }
    }
    let digest = Claim::new(
        ClaimKey::SoftwareLoadedDigest,
        ClaimValue::Digest {
            alg: 1,
            bytes: vec![7; 32],
        },
        ClaimSource::Agent { key_epoch: 3 },
        Coverage::Covered,
    )
    .unwrap();
    assert_eq!(digest.class(), ClaimClass::RuntimeObserved);
    assert!(
        !digest.is_measurement(),
        "an agent digest is never a measurement, whatever its coverage"
    );
    for bad in [
        "device.Identity",
        "device.identity ",
        "measured_boot.",
        "node.association",
        "",
    ] {
        assert_eq!(ClaimKey::parse(bad), None, "{bad:?}");
    }
}

/// Coverage is not a class: an uncovered HardwareMeasured setting stays HardwareMeasured in class but is not a
/// measurement; only a covered one is.
#[test]
fn ct_id_02_uncovered_is_not_a_measurement() {
    let src = ClaimSource::DeviceEvidence { format: 1 };
    for (cov, measured) in [
        (Coverage::Covered, true),
        (Coverage::NotCovered, false),
        (Coverage::Unknown, false),
    ] {
        let c = Claim::new(
            ClaimKey::DeviceSecurityConfig,
            ClaimValue::Uint(1),
            src,
            cov,
        )
        .unwrap();
        assert_eq!(c.class(), ClaimClass::HardwareMeasured);
        assert_eq!(c.is_measurement(), measured, "{cov:?}");
    }
}

/// WP-M0-17 task 4 fixture: a service key bound to a node. The association, MK link, roles and scope are
/// AdministratorAuthorized, the key is RuntimeObserved, and nothing is HardwareMeasured or a measurement.
#[test]
fn ct_id_02_service_association_fixture() {
    let a = ServiceAssociation {
        device_identity: b"bf3-device-identity-fixture".to_vec(),
        mk_fingerprint: [0x11; 32],
        roles: vec!["storage".into(), "lb".into()],
        namespace_scope: vec!["pool-a".into()],
        service_key_spki_sha256: [0x22; 32],
        topology_gen: 4,
        policy_gen: 9,
        key_epoch: 2,
    };
    let claims = service_association(&a).unwrap();
    let got: Vec<(String, ClaimClass)> =
        claims.iter().map(|c| (c.key().text(), c.class())).collect();
    assert_eq!(
        got,
        vec![
            (
                "node.device_association".to_owned(),
                ClaimClass::AdministratorAuthorized
            ),
            (
                "node.mk_fingerprint".to_owned(),
                ClaimClass::AdministratorAuthorized
            ),
            (
                "role.assignment".to_owned(),
                ClaimClass::AdministratorAuthorized
            ),
            (
                "role.namespace_scope".to_owned(),
                ClaimClass::AdministratorAuthorized
            ),
            ("service.key_spki".to_owned(), ClaimClass::RuntimeObserved),
        ]
    );
    assert!(
        claims
            .iter()
            .all(|c| c.class() != ClaimClass::HardwareMeasured && !c.is_measurement())
    );
    assert_eq!(
        claims[4].value(),
        &ClaimValue::Digest {
            alg: 1,
            bytes: vec![0x22; 32]
        }
    );
    assert_eq!(claims[2].value(), &ClaimValue::Text("storage,lb".into()));
}
