//! CT-FFI-11 positive control for the fabric shim (SEAM-10 §10, 0.6; design note E6). The native-absence oracle
//! (`nv-stx-testkit::native_absence`) must report the fabric shim once it *is* loaded, so its clean result for
//! nv-stx-lb and nv-stx-storage built with `provider-fabric` is not vacuous.
//!
//! This file is its own test binary with one test, so nothing else in the process has loaded the shim. Before the
//! load the oracle is healthy and clean; after `FabricShim::load` it is not clean, and the mapping names
//! `nvstx_fabric_shim`. It needs `NVSTX_FABRIC_SHIM_LIB` (a built null shim), so it is ignored in the workspace run.
//! Run with `--ignored` but without the variable, it fails as NO DATA.
#![cfg(target_os = "linux")] // /proc/self/maps
#![allow(clippy::unwrap_used, clippy::expect_used)] // an integration-test file; SEAM-01 §3.11

use std::os::unix::fs::PermissionsExt;

use nv_stx_fabric::{FabricArtifact, FabricShim, NodeMode, SignatureState};
use nv_stx_testkit::native_absence::observe_self;

#[test]
#[ignore = "needs NVSTX_FABRIC_SHIM_LIB (a built null fabric shim)"]
fn ct_ffi_11_fabric_shim_load_is_detected() {
    let src = std::env::var_os("NVSTX_FABRIC_SHIM_LIB").expect(
        "NO DATA: NVSTX_FABRIC_SHIM_LIB is unset; build native/fabric-shim and point it at the .so",
    );
    let bytes = std::fs::read(&src).unwrap();
    let dir = std::env::temp_dir().join(format!("nv-stx-fabric-ct-ffi-11-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("libnvstx_fabric_shim.so.0");
    std::fs::write(&path, &bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes).as_ref());

    // Harness health and the paired negative: before the load the oracle reads /proc and sees nothing native.
    let before = observe_self().unwrap();
    assert!(
        before.harness_healthy(),
        "NO DATA, /proc/self unreadable: {before:?}"
    );
    assert!(
        before.is_clean(),
        "native state before the load: {before:?}"
    );

    let shim = FabricShim::load(
        &FabricArtifact {
            path: path.clone(),
            sha256,
            signature: SignatureState::UnsignedDevelopment,
        },
        NodeMode::Development,
    )
    .unwrap();
    let after = observe_self().unwrap();
    let _ = std::fs::remove_dir_all(&dir); // the mapping outlives the file; the shim is never unloaded
    assert!(shim.build().is_null_backend());
    assert!(
        after.harness_healthy(),
        "NO DATA, /proc/self unreadable: {after:?}"
    );
    assert!(
        !after.is_clean(),
        "the oracle missed the fabric shim: {after:?}"
    );
    assert!(
        after
            .vendor_mappings
            .iter()
            .any(|m| m.contains("nvstx_fabric_shim")),
        "{:?}",
        after.vendor_mappings
    );
}
