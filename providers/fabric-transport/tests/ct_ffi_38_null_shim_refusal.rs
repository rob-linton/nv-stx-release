//! CT-FFI-38 (live half): "unrunnable without EFA", end to end. The real null fabric shim is admitted, loaded and
//! probed, and the provider's registration step refuses it: there is no path on which this scaffold registers
//! `RdmaLibfabric`.
//!
//! Needs `NVSTX_FABRIC_SHIM_LIB` (see `crates/nv-stx-fabric/tests/ct_ffi_37_live.rs`, which also explains why the
//! harness stages a 0644 copy). Ignored by default; run with `--ignored`. Without the variable it fails as NO DATA,
//! never passes.
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;

use nv_stx_fabric_transport::{
    FabricArtifact, FabricShim, NodeMode, Refusal, SignatureState, register,
};

#[test]
#[ignore = "needs NVSTX_FABRIC_SHIM_LIB (a built null fabric shim)"]
fn ct_ffi_38_live_null_shim_never_registers() {
    let Some(src) = std::env::var_os("NVSTX_FABRIC_SHIM_LIB") else {
        panic!(
            "NO DATA: NVSTX_FABRIC_SHIM_LIB is unset; build native/fabric-shim and point it at the .so"
        );
    };
    let bytes = std::fs::read(&src).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "nv-stx-fabric-transport-live-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("libnvstx_fabric_shim.so.0");
    std::fs::write(&path, &bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let sha256: [u8; 32] = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes)
        .as_ref()
        .try_into()
        .unwrap();
    let a = FabricArtifact {
        path,
        sha256,
        signature: SignatureState::UnsignedDevelopment,
    };
    // Development is the only mode that admits the null build at all; it loads, probes, and is refused.
    let outcome = FabricShim::load(&a, NodeMode::Development)
        .map(|shim| (shim.probe(), register(&shim, NodeMode::Development)));
    let _ = std::fs::remove_dir_all(&dir);
    let (probe, registration) = outcome.unwrap();
    // Harness health: the shim really loaded and probed (the null report), so the refusal below is the rule's.
    let report = probe.unwrap();
    assert_eq!((report.provider.as_str(), report.device_count), ("", 0));
    assert_eq!(
        registration,
        Err(Refusal::ProviderNotQualified {
            provider: String::new()
        })
    );
}
