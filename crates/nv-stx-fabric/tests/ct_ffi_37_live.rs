//! CT-FFI-37 (live half): load the built null fabric shim through the real admission path and probe it.
//!
//! Needs `NVSTX_FABRIC_SHIM_LIB` = the path of a `libnvstx_fabric_shim.so.0` built from `native/fabric-shim` with
//! the null backend. Ignored by default; run with `cargo test -p nv-stx-fabric -- --ignored`. Run with `--ignored`
//! but without the variable, it fails as NO DATA: a live test that loaded nothing is never a pass.
//!
//! Harness: a CMake build directory under umask 002 leaves the library group-writable, which admission refuses
//! (`WritableFile`, as it must). The harness therefore stages a 0644 copy, as an installer would, and admits that.
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use nv_stx_fabric::{
    AdmissionError, Emulation, FabricArtifact, FabricError, FabricShim, NodeMode, SignatureState,
};

/// Stages a 0644 copy of the built shim in a private directory; returns the artifact and the directory to remove.
/// An unset `NVSTX_FABRIC_SHIM_LIB` is an error the test unwraps: NO DATA, never a pass.
fn staged(tag: &str) -> Result<(FabricArtifact, PathBuf), String> {
    let src = std::env::var_os("NVSTX_FABRIC_SHIM_LIB").ok_or(
        "NO DATA: NVSTX_FABRIC_SHIM_LIB is unset; build native/fabric-shim and point it at the .so",
    )?;
    let io = |e: std::io::Error| format!("staging the shim: {e}");
    let bytes = std::fs::read(&src).map_err(io)?;
    let dir = std::env::temp_dir().join(format!("nv-stx-fabric-live-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(io)?;
    let path = dir.join("libnvstx_fabric_shim.so.0");
    std::fs::write(&path, &bytes).map_err(io)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).map_err(io)?;
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes).as_ref());
    Ok((
        FabricArtifact {
            path,
            sha256,
            signature: SignatureState::UnsignedDevelopment,
        },
        dir,
    ))
}

#[test]
#[ignore = "needs NVSTX_FABRIC_SHIM_LIB (a built null fabric shim)"]
fn ct_ffi_37_live_null_shim_loads_in_development_and_probes_nothing() {
    let (a, dir) = staged("dev").unwrap();
    let loaded = FabricShim::load(&a, NodeMode::Development);
    let probed = loaded.as_ref().map(|s| (s.build().clone(), s.probe()));
    let _ = std::fs::remove_dir_all(&dir);
    let (b, r) = probed.unwrap();
    assert_eq!((b.abi_major, b.abi_minor), (0, 1));
    assert!(b.is_null_backend());
    assert_eq!(b.backend, "null");
    assert_eq!(b.seam_version, nv_stx_fabric::SEAM_VERSION);
    let r = r.unwrap();
    assert_eq!(r.provider, "");
    assert_eq!(r.device_count, 0);
    assert_eq!((r.write, r.read), (Emulation::Unknown, Emulation::Unknown));
}

#[test]
#[ignore = "needs NVSTX_FABRIC_SHIM_LIB (a built null fabric shim)"]
fn ct_ffi_37_live_production_refuses_the_null_shim() {
    let (mut a, dir) = staged("prod").unwrap();
    a.signature = SignatureState::Signed;
    let prod = FabricShim::load(&a, NodeMode::Production);
    // Paired positive on the same staged bytes: the refusal comes from the build check, not from the file.
    let dev = FabricShim::load(&a, NodeMode::Development).map(|_| ());
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        prod.unwrap_err(),
        FabricError::Admission(AdmissionError::NullBackendInProduction)
    );
    assert_eq!(dev, Ok(()));
}
