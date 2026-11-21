//! CT-NVP-42 (SEAM-26 §3.5 row 11, §3.28; golden-fixture part): the fsp01 row stays `Development`, and a resource
//! recorded `qualification_eligible = false` (the host-exported NVMe-oF disk) blocks every production claim that
//! depends on it. The real-card part (the fsp01 registry read from the card) is owed to the card window.
//!
//! Oracles: the committed fsp01 row `schemas/records/nvp/fixtures/platform-matrix-row/v1/dev-bf3-b3220-doca3.5.json`
//! (written by `tools/fixture-ref/nvp_matrix_row.py`, not by this crate), and the §3.28 table's NVMe-oF row
//! (external owner `0x8000`, `Use` to nv-stx, `qualification_eligible = false`), hand-copied below; for the baseline,
//! the committed fsp01 registry `tests/benchmarks/m0/platform/fsp01-registry.v0.json` (WP-M0-04 task 1).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_platform::matrix::{ApprovalRecord, PlatformMatrixRow, QualificationClass, RowStatus};
use nv_stx_platform::ownership::{
    DelegatedRights, Delegation, OwnerId, OwnershipState, PlatformResourceKind, Registry,
    ResourceId, ResourceOwnershipRecord, m0_baseline,
};

/// Every record of `m0_baseline()` has exactly one counterpart in the committed fsp01 registry (same kind, and the
/// selector's resource part after the kind prefix equals the record's resource), and the two agree on
/// `qualification_eligible`.
#[test]
fn ct_nvp_42_the_m0_baseline_agrees_with_the_fsp01_registry() {
    let p = format!(
        "{}/../../tests/benchmarks/m0/platform/fsp01-registry.v0.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let oracle: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let oracle = oracle["records"].as_array().unwrap();
    let baseline = m0_baseline();
    assert!(
        !baseline.is_empty(),
        "the baseline holds records to compare"
    );
    for r in &baseline {
        let kind = format!("{:?}", r.kind);
        let matches: Vec<&serde_json::Value> = oracle
            .iter()
            .filter(|o| {
                o["kind"].as_str() == Some(kind.as_str())
                    && o["selector"]
                        .as_str()
                        .and_then(|s| s.split_once('/'))
                        .is_some_and(|(_, res)| res == r.resource.as_str())
            })
            .collect();
        assert_eq!(
            matches.len(),
            1,
            "{kind} {}: one fsp01 registry record",
            r.resource.as_str()
        );
        let want = matches[0]["qualification_eligible"]
            .as_bool()
            .unwrap_or_else(|| panic!("{kind}: qualification_eligible is a bool in the oracle"));
        assert_eq!(
            r.qualification_eligible,
            want,
            "{kind} {}: qualification_eligible",
            r.resource.as_str()
        );
    }
}

const DISK: PlatformResourceKind = PlatformResourceKind::WritableDisk;

fn fsp01_row() -> PlatformMatrixRow {
    let p = format!(
        "{}/../../schemas/records/nvp/fixtures/platform-matrix-row/v1/dev-bf3-b3220-doca3.5.json",
        env!("CARGO_MANIFEST_DIR")
    );
    PlatformMatrixRow::from_json(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn qualified(mut r: PlatformMatrixRow, class: QualificationClass) -> PlatformMatrixRow {
    r.class = class;
    r.status = RowStatus::Qualified;
    r.approved_by = vec![ApprovalRecord {
        by: "operator".into(),
        date: "2026-11-08".into(),
    }];
    r
}

fn id(s: &str) -> ResourceId {
    ResourceId::new(s).unwrap()
}

fn disk(resource: &str, owner: OwnerId, eligible: bool) -> ResourceOwnershipRecord {
    ResourceOwnershipRecord {
        kind: DISK,
        resource: id(resource),
        generation: 1,
        state: OwnershipState::Assigned,
        owner,
        delegations: vec![Delegation {
            id: nv_stx_types::platform::DelegationId(1),
            version: 1,
            delegate: OwnerId::NVSTX,
            rights: DelegatedRights::Use,
            active: true,
        }],
        qualification_eligible: eligible,
    }
}

const NVMEOF: &str = "nvmeof.nqn.2014-08.org.example:fixture-target/1";
const ELIGIBLE: &str = "nvme0n1";

fn registry() -> Registry {
    Registry::with_records([
        // §3.28: the host-exported development disk, owned by the host's NVMe-oF target
        disk(NVMEOF, OwnerId(0x8000), false),
        disk(ELIGIBLE, OwnerId(0x8001), true),
    ])
}

/// The committed fsp01 row is `Development`, and even approved and qualified it never satisfies a production claim.
#[test]
fn ct_nvp_42_the_fsp01_row_stays_development() {
    let row = fsp01_row();
    assert_eq!(row.class, QualificationClass::Development);
    let q = qualified(row, QualificationClass::Development);
    assert_eq!(q.check(), Ok(()));
    let reg = registry();
    assert!(q.is_qualified_for_claim(QualificationClass::Development, &reg, [(DISK, &id(NVMEOF))]));
    assert!(!q.is_qualified_for_claim(QualificationClass::Production, &reg, []));
}

/// DENY: a production claim depending on the ineligible disk, or on an unrecorded resource, is refused; ALLOW: the
/// same production row's claim on an eligible disk stands.
#[test]
fn ct_nvp_42_an_ineligible_resource_blocks_a_production_claim() {
    let prod = qualified(fsp01_row(), QualificationClass::Production);
    assert_eq!(prod.check(), Ok(()));
    let reg = registry();
    let (nvmeof, eligible, unknown) = (id(NVMEOF), id(ELIGIBLE), id("nvme9n1"));

    // ALLOW
    assert!(prod.is_qualified_for_claim(QualificationClass::Production, &reg, [(DISK, &eligible)]));
    assert!(reg.production_blockers([(DISK, &eligible)]).is_empty());
    // DENY: the host-exported disk
    assert!(!prod.is_qualified_for_claim(
        QualificationClass::Production,
        &reg,
        [(DISK, &eligible), (DISK, &nvmeof)]
    ));
    assert_eq!(
        reg.production_blockers([(DISK, &eligible), (DISK, &nvmeof)]),
        vec![(DISK, nvmeof.clone())]
    );
    // DENY: no record is never "eligible"; nor is the right resource under another kind
    assert_eq!(
        reg.production_blockers([(DISK, &unknown)]),
        vec![(DISK, unknown.clone())]
    );
    assert!(!prod.is_qualified_for_claim(
        QualificationClass::Production,
        &reg,
        [(PlatformResourceKind::StorageController, &eligible)]
    ));
}

/// A record the registry creates on assignment starts ineligible: eligibility is recorded, never assumed.
#[test]
fn ct_nvp_42_an_assigned_record_starts_ineligible() {
    let mut reg = Registry::with_records([]);
    let r = reg.assign(DISK, &id("nvme2n1"), OwnerId(0x8002)).unwrap();
    assert!(!r.qualification_eligible);
    assert_eq!(reg.production_blockers([(DISK, &id("nvme2n1"))]).len(), 1);
}
