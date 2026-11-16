//! WP-D1-18 slice 2, the evidence's providers section over a real packages store (SEAM-17 §3.19 Evidence row:
//! "provider/install states"): each hosted instance's latest `0x8032` record, read from the journal's frames, and each
//! provider entry's release from it. Oracle: the records this test appended, never the section's own reader.

use nv_stx_config::installation_record::{
    self as irec, DesiredState, InstallationRecord, InstallationState,
};
use nv_stx_mgmt_api::recovery::{EvidenceSection, InstallationEvidence};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::InstallationId;

use super::*;
use crate::devmode::tests::{NODE, dev_card};

fn record(id: u8, instance: &str, generation: u64, state: InstallationState) -> InstallationRecord {
    InstallationRecord {
        installation_id: InstallationId::from_bytes([id; 16]).unwrap(),
        instance: nv_stx_config::installation_record::Instance::Hosted(instance.parse().unwrap()),
        artifact: [id; 32],
        generation,
        state,
        dep_code: (state == InstallationState::Failed).then(|| "DEP_HELPER_REFUSED".to_owned()),
        floor: None,
        desired: DesiredState::Enabled,
        removal: None,
        reason: None,
    }
}

/// ALLOW: CP-023 replaced (generation 1, then 2 active) and authn-reference failed: the section lists each instance's
/// latest record (CP-023's generation 2, not 1; authn-reference, which the services list does not name), and the
/// CP-023 provider entry carries generation 2's digest. PRESERVE: CP-020, with no record, has no release.
#[test]
fn recovery_evidence_reports_each_instances_latest_installation_record() {
    let d = tmp("recovery-evidence-installs");
    let c = dev_card(&d.0.join("card"), true);
    for r in [
        record(1, "cp-023", 1, InstallationState::Active),
        record(2, "cp-023", 2, InstallationState::Active),
        record(3, "authn-reference", 1, InstallationState::Failed),
    ] {
        c.dyn_journal()
            .lock()
            .unwrap()
            .append_batch(&[(
                irec::RECORD_TYPE,
                r.payload_version(),
                irec::encode(&r).unwrap(),
            )])
            .unwrap();
    }
    fs::create_dir_all(d.0.join("trust")).unwrap();
    let packages = d.0.join("packages");
    fs::create_dir_all(&packages).unwrap();
    let p = PackageHost::open(
        &packages,
        d.0.join("trust/policy.json"),
        card_facts(),
        NOW_MS,
        c.dyn_journal(),
    )
    .unwrap();
    let node = NodeId::from_bytes(NODE).unwrap();
    let h = local::ClaimHost::open(c.dyn_journal(), node, 1_762_400_000_000)
        .unwrap()
        .0
        .with_packages(Some(Arc::new(p)));

    let EvidenceSection::Available(s) = crate::recovery::evidence::providers(&h) else {
        panic!("the providers section was not read");
    };
    let want = |id: u8, instance: &str, generation: &str, state: &str, dep: Option<&str>| {
        InstallationEvidence {
            installation_id: InstallationId::from_bytes([id; 16]).unwrap().to_text(),
            instance: instance.to_owned(),
            artifact_digest: ArtifactDigest([id; 32]).to_string(),
            generation: generation.to_owned(),
            state: state.to_owned(),
            dep_code: dep.map(str::to_owned),
        }
    };
    assert_eq!(
        s.installations,
        vec![
            want(
                3,
                "authn-reference",
                "1",
                "failed",
                Some("DEP_HELPER_REFUSED")
            ),
            want(2, "cp-023", "2", "active", None),
        ]
    );
    let release = |name: &str| {
        s.providers
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.release.clone())
    };
    assert_eq!(
        release("nv-stx-provider@cp-023"),
        Some(Some(ArtifactDigest([2; 32]).to_string()))
    );
    assert_eq!(release("nv-stx-provider@cp-020"), Some(None));
}

/// DENY of an empty substitute: a `0x8032` frame that does not decode makes the section unavailable, never an empty or
/// partial list (SEAM-17 INV-MGT-04's rule for an unreadable source).
#[test]
fn recovery_evidence_providers_are_unavailable_when_a_record_does_not_decode() {
    let d = tmp("recovery-evidence-corrupt");
    let c = dev_card(&d.0.join("card"), true);
    c.dyn_journal()
        .lock()
        .unwrap()
        .append_batch(&[(irec::RECORD_TYPE, irec::PAYLOAD_VERSION, vec![0xFF])])
        .unwrap();
    fs::create_dir_all(d.0.join("trust")).unwrap();
    let packages = d.0.join("packages");
    fs::create_dir_all(&packages).unwrap();
    let opened = PackageHost::open(
        &packages,
        d.0.join("trust/policy.json"),
        card_facts(),
        NOW_MS,
        c.dyn_journal(),
    );
    // a store that refuses to open over the corrupt record is also never an empty list: no packages store at all
    let node = NodeId::from_bytes(NODE).unwrap();
    let h = local::ClaimHost::open(c.dyn_journal(), node, 1_762_400_000_000)
        .unwrap()
        .0
        .with_packages(opened.ok().map(Arc::new));
    assert!(
        matches!(
            crate::recovery::evidence::providers(&h),
            EvidenceSection::Unavailable { .. }
        ),
        "a corrupt installation record gave a list"
    );
}
