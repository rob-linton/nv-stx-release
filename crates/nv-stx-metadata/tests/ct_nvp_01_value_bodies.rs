//! CT-NVP-01 (SEAM-26 §10), the value half: the infrastructure family `0x10` bodies v1, PlatformResourceOwnership
//! (`schema_id` 0x1A01, SEAM-26 §3.5) and OwnerCatalogEntry (0x1A02, §3.4), against
//! `schemas/records/nvp/fixtures/platform-ownership-bodies/v1/cases.hex`, which `tools/fixture-ref/nvp_platform_ownership.py`
//! lays by hand without a protobuf library (an oracle independent of the prost mirror).
//!
//! - Every `ok` case decodes, holds the values the reference wrote (asserted here independently), and re-encodes byte
//!   for byte.
//! - Every negative is `MD_VALUE_MALFORMED`.
//! - Keys: both key forms validate as family `0x10`, and a body tells its own key from another's (self key, both
//!   halves).
//! - Non-vacuity: the case counts are asserted.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_metadata::MdCodecError;
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::platform::{
    Basis, OwnerCatalogEntry, OwnershipState, PlatformResourceOwnership, Rights, Scope,
    owner_catalog_key, ownership_key,
};
use nv_stx_metadata::records::publication::{Body, decode_body};
use nv_stx_types::platform::{OwnerId, PlatformResourceKind};

const CASES: &str =
    include_str!("../../../schemas/records/nvp/fixtures/platform-ownership-bodies/v1/cases.hex");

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

fn round_trip<B: Body>(c: &Case) -> B {
    let b: B = decode_body(&c.bytes).unwrap_or_else(|e| panic!("{} refused: {e:?}", c.name));
    assert_eq!(b.encode_to_vec(), c.bytes, "{} does not re-encode", c.name);
    b
}

fn refused<B: Body + std::fmt::Debug>(c: &Case) {
    match decode_body::<B>(&c.bytes) {
        Err(MdCodecError::ValueMalformed(_)) => {}
        other => panic!("{} must be MD_VALUE_MALFORMED, got {other:?}", c.name),
    }
}

#[test]
fn ct_nvp_01_value_bodies_match_the_independent_reference() {
    let all = cases();
    let ok = all.iter().filter(|c| c.expect == "ok").count();
    let bad = all
        .iter()
        .filter(|c| c.expect == "MD_VALUE_MALFORMED")
        .count();
    assert_eq!((ok, bad, all.len()), (6, 57, 63));
    for c in &all {
        match (c.message.as_str(), c.expect.as_str()) {
            ("PlatformResourceOwnership", "ok") => {
                round_trip::<PlatformResourceOwnership>(c);
            }
            ("OwnerCatalogEntry", "ok") => {
                round_trip::<OwnerCatalogEntry>(c);
            }
            ("PlatformResourceOwnership", _) => refused::<PlatformResourceOwnership>(c),
            ("OwnerCatalogEntry", _) => refused::<OwnerCatalogEntry>(c),
            (m, _) => panic!("unknown message {m}"),
        }
    }
}

fn case(name: &str) -> Case {
    cases().into_iter().find(|c| c.name == name).expect("case")
}

#[test]
fn ct_nvp_01_ok_cases_hold_the_reference_values() {
    let esw: PlatformResourceOwnership = round_trip(&case("assigned-esw"));
    assert_eq!(
        esw.resource_kind().unwrap(),
        PlatformResourceKind::SteeringDomain
    );
    assert_eq!(
        esw.resource_id().unwrap().to_string(),
        "nd_00000000000000000000000001:esw/0000:03:00.0"
    );
    assert_eq!((esw.generation, esw.owner), (3, 3));
    assert_eq!(esw.state(), OwnershipState::Assigned);
    assert!(matches!(
        esw.basis.as_ref().and_then(|b| b.basis.as_ref()),
        Some(Basis::AdministratorAssigned(a)) if a.approval == [0xa1; 20]
    ));
    assert!(esw.qualification_eligible && esw.delegations.is_empty());

    let disk: PlatformResourceOwnership = round_trip(&case("unassigned-disk-desired"));
    assert_eq!(disk.state(), OwnershipState::Unassigned);
    assert_eq!(disk.owner, 0);
    assert!(matches!(
        disk.scope.as_ref().and_then(|s| s.scope.as_ref()),
        Some(Scope::ClusterDesired(c)) if c.config_generation == 7
    ));

    let q: PlatformResourceOwnership = round_trip(&case("delegated-queue"));
    assert_eq!(q.delegations.len(), 2);
    let d0 = &q.delegations[0];
    assert_eq!(
        (d0.id, d0.version, d0.delegate, d0.granted_by),
        (1, 2, 1, 4)
    );
    assert!(matches!(
        d0.rights.as_ref().and_then(|r| r.rights.as_ref()),
        Some(Rights::Allocate(a)) if a.quota == 64
    ));
    assert_eq!(q.delegations[1].not_after_ms, Some(0));

    let lc: PlatformResourceOwnership = round_trip(&case("disputed-lifecycle"));
    assert_eq!(lc.state(), OwnershipState::Disputed);
    assert!(matches!(
        lc.delegations[0].rights.as_ref().and_then(|r| r.rights.as_ref()),
        Some(Rights::Operate(o)) if o.ops == ["evidence.collect", "inventory.read"]
    ));

    let os: OwnerCatalogEntry = round_trip(&case("owner-platform-os"));
    assert_eq!((os.id, os.instance.as_str()), (3, "fsp01 baseline"));
    let ovs: OwnerCatalogEntry = round_trip(&case("owner-external-ovs"));
    assert_eq!(ovs.product, "nvi-05-ovs");
}

#[test]
fn ct_nvp_01_keys_validate_and_bodies_know_their_own_key() {
    let esw: PlatformResourceOwnership = round_trip(&case("assigned-esw"));
    let rid = esw.resource_id().unwrap();
    let key = ownership_key(PlatformResourceKind::SteeringDomain, &rid);
    let (_, fam) = validate_key(key.as_bytes()).unwrap();
    assert_eq!(fam.name, "PlatformResourceOwnership");
    // PRESERVE: the body names its own key.
    assert!(esw.is_stored_under(key.as_bytes()));
    // DENY: the same body under another kind's key, or another resource's key, is told apart.
    assert!(
        !esw.is_stored_under(ownership_key(PlatformResourceKind::NetworkFunction, &rid).as_bytes())
    );
    let disk: PlatformResourceOwnership = round_trip(&case("unassigned-disk-desired"));
    assert!(
        !esw.is_stored_under(
            ownership_key(
                PlatformResourceKind::WritableDisk,
                &disk.resource_id().unwrap()
            )
            .as_bytes()
        )
    );

    let os: OwnerCatalogEntry = round_trip(&case("owner-platform-os"));
    let okey = owner_catalog_key(OwnerId::PLATFORM_OS);
    assert_eq!(
        okey.as_bytes(),
        [0x01, 0x10, 0x10, 0xFF, 0x01, 0x00, 0xFF, 0x03, 0x00, 0x01]
    );
    validate_key(okey.as_bytes()).unwrap();
    assert!(os.is_stored_under(okey.as_bytes()));
    assert!(!os.is_stored_under(owner_catalog_key(OwnerId::NV_STX).as_bytes()));
}
