//! SEAM-19 §3.15 step 6 under the explicit ABI basis (nv-stx ruling R2, 7 November 2026; ADMIN §5.2 L196, L200):
//! staging checks an artifact's `abi` keys against the platform release's host ABIs, installation against the
//! installed host's, and a key the selected inventory lacks is `DEP_ABI_INCOMPATIBLE` on either basis.
//!
//! The artifact is the reference's golden `plugin-worker-rpc.nvx` (`tools/fixture-ref/nvx.py` v12), whose only `abi`
//! key is `worker_rpc` 1.0, as `nv-stx-plugin pack` writes it; the inventories are the reference's
//! `abis-platform-release.json` and the card facts of `platform-fixture.json` (no worker host installed), so neither
//! side of a verdict comes from the code under test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use nv_stx_package::{
    AbiBasis, AdmissionMode, Ceilings, DepCode, DeploymentProfile, InstallAuthority, PlatformFacts,
    VerificationPolicy, verify_slice,
};

const PLUGIN: &[u8] =
    include_bytes!("../../../schemas/formats/fixtures/artifact/plugin-worker-rpc.nvx");
const RELEASE_ABIS: &[u8] =
    include_bytes!("../../../schemas/formats/fixtures/artifact/abis-platform-release.json");
const NOW: u64 = 1_793_491_200; // the reference's default, 2026-11-01T00:00:00Z

/// `platform-fixture.json`: the BF3 card facts, whose installed host is the core only (mgmt_api, supervisor).
fn card() -> PlatformFacts {
    PlatformFacts {
        deployment_profile: DeploymentProfile::Bluefield,
        host_class: None,
        triple: "aarch64-unknown-linux-gnu".into(),
        cpu_features: ["aes", "crc", "lse", "neon", "sha2"]
            .map(String::from)
            .to_vec(),
        glibc: "2.39".into(),
        kernel: "6.8".into(),
        os: "ubuntu-24.04".into(),
        bsp: "BF-BSP-4.16.0".into(),
        doca: Some("3.5.0".into()),
        card: "bf3-b3220".into(),
        installed_abis: [("mgmt_api", "1.0"), ("supervisor", "1.0")]
            .map(|(k, v)| (k.to_owned(), vec![v.to_owned()]))
            .into(),
        installed_dependencies: Vec::new(),
        vendor_linked_dependencies: Vec::new(),
    }
}

/// `Ok(())`, or the refusal's code, step and detail, verifying the plugin in Development under node authority and the
/// interim node ceilings on `basis`.
fn verdict(pf: &PlatformFacts, basis: AbiBasis<'_>) -> Result<(), (DepCode, u8, String)> {
    let ceilings = Ceilings::interim_node().unwrap();
    let policy = VerificationPolicy {
        mode: AdmissionMode::Development {
            epoch: NonZeroU64::new(2).unwrap(),
        },
        trust: None,
        platform: pf,
        abi_basis: basis,
        staging_budget_bytes: 2_147_483_648,
        expected_digest: None,
        now_unix_s: Some(NOW),
        install_authority: InstallAuthority::Node,
        ceilings: Some(&ceilings),
    };
    match verify_slice(PLUGIN, &policy) {
        Ok(_) => Ok(()),
        Err(e) => {
            let r = e
                .rejection()
                .unwrap_or_else(|| panic!("not a verdict: {e}"));
            Err((r.code, r.step(), r.detail.clone()))
        }
    }
}

fn release() -> BTreeMap<String, Vec<String>> {
    serde_json::from_slice(RELEASE_ABIS).unwrap()
}

/// ALLOW (staging): on a node with no worker host installed, the plugin's `worker_rpc` is checked against the
/// platform release's host ABIs and passes, and so does every later step.
#[test]
fn staging_checks_worker_rpc_against_the_platform_release() {
    let pf = card();
    assert!(!pf.installed_abis.contains_key("worker_rpc"));
    let release = release();
    assert_eq!(verdict(&pf, AbiBasis::PlatformRelease(&release)), Ok(()));
    assert_eq!(
        AbiBasis::PlatformRelease(&release).as_str(),
        "platform_release"
    );
}

/// DENY (installation): the same artifact on the same node, checked against the installed host, is refused at step 6
/// with `DEP_ABI_INCOMPATIBLE`, because no worker host is installed; it is never "nothing to check".
#[test]
fn installation_refuses_worker_rpc_with_no_worker_host_installed() {
    assert_eq!(
        verdict(&card(), AbiBasis::InstalledHost),
        Err((DepCode::AbiIncompatible, 6, "abi worker_rpc 1.0".to_owned()))
    );
    assert_eq!(AbiBasis::InstalledHost.as_str(), "installed_host");
}

/// PRESERVE (installation): once a worker host is installed (its `worker_rpc` in the installed inventory) the
/// installed-host basis passes; and a platform release that defines no worker host refuses at staging too, so the
/// basis selects the inventory, it never skips the check.
#[test]
fn each_basis_reads_only_its_own_inventory() {
    let mut with_host = card();
    with_host
        .installed_abis
        .insert("worker_rpc".into(), vec!["1.0".into()]);
    assert_eq!(verdict(&with_host, AbiBasis::InstalledHost), Ok(()));
    let core_only: BTreeMap<String, Vec<String>> = card().installed_abis;
    assert_eq!(
        verdict(&with_host, AbiBasis::PlatformRelease(&core_only)),
        Err((DepCode::AbiIncompatible, 6, "abi worker_rpc 1.0".to_owned()))
    );
}
