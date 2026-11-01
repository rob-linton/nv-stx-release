//! CT-FFI-11 positive control (SEAM-10 §10; D35 plan-check R-G): the native-absence checks of
//! `nv-stx-testkit::native_absence` fail when the shim *is* loaded, so their clean result in the data-service tests is
//! not vacuous. Needs `NVSTX_SHIM_LIB` (the built `libnvstx_nvidia_shim.so.1.0.0`), so it is `#[ignore]` in the
//! workspace run. Run it with `-- --ignored` on each host whose clean results it backs: the aarch64 builder is the
//! one R-G cites, because no aarch64 shim can load on x86_64.
//!
//! In process, the shim's mapping appears in `/proc/self/maps` after `ShimLibrary::load` and not before. For the
//! artifact view, the test re-runs itself as a child under `LD_DEBUG=files`: the child's load shows in the loader's
//! report as a `/proc/self/fd/N` object, the path `ShimHandle::open` uses. Locked memory and device descriptors have
//! no live positive here (an `mlock` needs `unsafe` outside the allowlist, and these hosts have no RDMA device); the
//! testkit's sample tests cover their positives.
#![cfg(target_os = "linux")] // /proc and glibc LD_DEBUG; other workstation targets build nothing here
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::{Path, PathBuf};
use std::sync::Arc;

use nv_stx_nvidia::{AdmittedArtifact, NodeMode, ShimLibrary, SignatureState};
use nv_stx_testkit::native_absence::{observe_self, run_traced};

const CHILD_ENV: &str = "NVSTX_CT_FFI_11_CHILD";
const TEST_NAME: &str = "ct_ffi_11_shim_load_is_detected";

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Installs a 0755 copy of the built shim, the way packaging would, and loads it in development mode. Returns the
/// library and the copy's directory, which the caller removes when done (the mapping outlives the file).
fn load_shim() -> (Arc<ShimLibrary>, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let built =
        PathBuf::from(std::env::var("NVSTX_SHIM_LIB").expect("NVSTX_SHIM_LIB unset: NO DATA"));
    let bytes = std::fs::read(&built).expect("read shim");
    let pins_file =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../native/nvidia-shim/vendor-pins.toml");
    let pins = sha256(&std::fs::read(pins_file).expect("read vendor-pins.toml"));
    let dir = std::env::temp_dir().join(format!("nvstx-ctffi11-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let lib_path = dir.join("libnvstx_nvidia_shim.so.1");
    std::fs::write(&lib_path, &bytes).expect("install copy");
    std::fs::set_permissions(&lib_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let a = AdmittedArtifact {
        path: lib_path,
        sha256: sha256(&bytes),
        signature: SignatureState::UnsignedDevelopment,
        vendor_pins_digest: pins,
    };
    let lib =
        ShimLibrary::load(&a, NodeMode::Development).expect("development load of the null build");
    (lib, dir)
}

#[test]
#[ignore = "needs NVSTX_SHIM_LIB; run with -- --ignored (D35 CT-FFI-11 positive control)"]
fn ct_ffi_11_shim_load_is_detected() {
    if std::env::var_os(CHILD_ENV).is_some() {
        // Child: load and exit; the parent reads the loader's report of this process.
        let (_lib, dir) = load_shim();
        std::fs::remove_dir_all(dir).expect("remove the child's copy");
        return;
    }
    // (i) Before the load, the in-process check is clean of the shim (and the read is healthy).
    let before = observe_self().unwrap();
    assert!(before.harness_healthy(), "harness: NO DATA: {before:?}");
    assert!(
        !before
            .vendor_mappings
            .iter()
            .any(|m| m.contains("nvstx_nvidia_shim")),
        "the shim was mapped before any load: {before:?}"
    );
    // (ii) After the load, the same check reports it: the clean results elsewhere are not vacuous.
    let (_lib, dir) = load_shim();
    let after = observe_self().unwrap();
    assert!(
        after
            .vendor_mappings
            .iter()
            .any(|m| m.contains("libnvstx_nvidia_shim")),
        "the in-process check missed a loaded shim: {after:?}"
    );
    assert!(!after.is_clean());
    // (iii) The artifact view: a child that loads the shim shows a native load in the loader's report.
    let exe = std::env::current_exe().unwrap();
    let run = run_traced(
        &exe,
        &[
            "--exact",
            TEST_NAME,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ],
        &[(CHILD_ENV, "1")],
    )
    .unwrap();
    assert!(
        run.harness_healthy(),
        "harness: NO DATA, LD_DEBUG reported no C library"
    );
    assert!(run.success, "the child load failed");
    let native = run.native_loads();
    assert!(
        native
            .iter()
            .any(|o| o.dynamic && o.file.starts_with("/proc/self/fd/")),
        "the artifact check missed the child's shim load: {native:?}"
    );
    std::fs::remove_dir_all(dir).expect("remove the parent's copy");
}
