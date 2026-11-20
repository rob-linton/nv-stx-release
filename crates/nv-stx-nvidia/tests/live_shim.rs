//! Live test against the CMake-built shim (plan R5; CT-FFI-01 load half, CT-FFI-25, CT-FFI-28 unit half, CT-FFI-12
//! null half). Needs `NVSTX_SHIM_LIB` (the built `libnvstx_nvidia_shim.so.1.0.0`), so it is `#[ignore]` in the
//! workspace run; `native/nvidia-shim/tools/qualify.sh` runs it with `--ignored` and fails on zero tests run.
//! Results are SIMULATED (null backend).

use std::path::{Path, PathBuf};

use nv_stx_nvidia::{
    AdmissionError, AdmittedArtifact, ContextConfig, NativeContext, NativeError, NodeMode,
    ShimLibrary, SignatureState, Support, build_flags,
};

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn admitted(path: &Path, sha: [u8; 32], pins: [u8; 32]) -> AdmittedArtifact {
    AdmittedArtifact {
        path: path.to_path_buf(),
        sha256: sha,
        signature: SignatureState::UnsignedDevelopment,
        vendor_pins_digest: pins,
    }
}

#[test]
#[ignore = "needs NVSTX_SHIM_LIB; run by native/nvidia-shim/tools/qualify.sh"]
fn live_shim_load_admission_and_discovery() {
    use std::os::unix::fs::PermissionsExt;
    let built =
        PathBuf::from(std::env::var("NVSTX_SHIM_LIB").expect("NVSTX_SHIM_LIB unset: NO DATA"));
    let bytes = std::fs::read(&built).expect("read shim");
    // Independent oracle for vendor_pins_digest: the SHA-256 of vendor-pins.toml (the CMake definition).
    let pins_file =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../native/nvidia-shim/vendor-pins.toml");
    let pins = sha256(&std::fs::read(pins_file).expect("read vendor-pins.toml"));
    // Install a copy the way packaging would: 0755, not group/world-writable (the loader refuses writable files).
    let dir = std::env::temp_dir().join(format!("nvstx-live-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let lib_path = dir.join("libnvstx_nvidia_shim.so.1");
    std::fs::write(&lib_path, &bytes).expect("install copy");
    std::fs::set_permissions(&lib_path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let good = admitted(&lib_path, sha256(&bytes), pins);
    // The same bytes, group-writable: refused (paired with the 0755 copy loading below).
    let writable = dir.join("writable.so");
    std::fs::write(&writable, &bytes).expect("write");
    std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o775)).expect("chmod");
    assert_eq!(
        ShimLibrary::load(
            &admitted(&writable, sha256(&bytes), pins),
            NodeMode::Development
        )
        .err(),
        Some(NativeError::Admission(AdmissionError::WritableFile))
    );

    // Development admits the null build; its flags say NULL_BACKEND.
    let lib = ShimLibrary::load(&good, NodeMode::Development).expect("development load");
    assert!(lib.build_info().build_flags & build_flags::NULL_BACKEND != 0);
    assert_eq!(lib.build_info().abi_major, 1);
    assert_eq!(lib.build_info().seam_version, nv_stx_nvidia::SEAM_VERSION);
    // CT-FFI-25: production refuses it.
    assert!(matches!(
        ShimLibrary::load(&good, NodeMode::Production),
        Err(NativeError::Admission(AdmissionError::TestBuildInProduction(bits))) if bits & build_flags::NULL_BACKEND != 0
    ));
    // Wrong vendor pins: refused (paired with `good` above).
    let mut bad_pins = good.clone();
    bad_pins.vendor_pins_digest[0] ^= 1;
    assert_eq!(
        ShimLibrary::load(&bad_pins, NodeMode::Development).err(),
        Some(NativeError::Admission(AdmissionError::VendorPinsMismatch))
    );
    // CT-FFI-28 (unit half): a copy with one byte changed is not loaded against the original's digest.
    let tampered = dir.join("tampered.so");
    let mut t = bytes.clone();
    let mid = t.len() / 2;
    t[mid] ^= 0xFF;
    std::fs::write(&tampered, &t).expect("write tampered");
    std::fs::set_permissions(&tampered, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let mut ta = good.clone();
    ta.path = tampered.clone();
    assert_eq!(
        ShimLibrary::load(&ta, NodeMode::Development).err(),
        Some(NativeError::Admission(AdmissionError::DigestMismatch))
    );

    // Discovery through the real shim: allowlist only; SIMULATED DMA usable only in development (INV-FFI-14).
    let ctx = NativeContext::create(
        lib.clone(),
        ContextConfig {
            development_mode: true,
            on_fail_stop: nv_stx_nvidia::FailStopPolicy::Latch, // a harness observes the latch
            ..ContextConfig::default()
        },
    )
    .expect("ctx");
    assert!(ctx.discover(&["mlx5_0"]).expect("discover").is_empty());
    let devs = ctx.discover(&["nvstx_null0"]).expect("discover");
    assert_eq!(devs.len(), 1);
    assert_eq!(devs[0].name, "nvstx_null0");
    assert_eq!(devs[0].engines.len(), 8);
    let dma = devs[0]
        .engines
        .iter()
        .find(|e| e.engine_kind == 4)
        .expect("dma entry");
    assert_eq!(dma.support, Support::Simulated);
    assert!(dma.usable(NodeMode::Development) && !dma.usable(NodeMode::Production));
    // Part B3a: the null backend's software EC (1) and decompression (2) engines are SIMULATED, and like DMA they are
    // usable in development only, never in production (SEAM-10 INV-FFI-14).
    // S0.9 task 3: and its cuObject server engine (7), which moves no data
    for kind in [1u32, 2, 7] {
        let e = devs[0]
            .engines
            .iter()
            .find(|e| e.engine_kind == kind)
            .expect("entry");
        assert_eq!(e.support, Support::Simulated, "engine kind {kind}");
        assert!(
            e.usable(NodeMode::Development) && !e.usable(NodeMode::Production),
            "engine kind {kind}"
        );
    }
    for kind in [3u32, 6] {
        let e = devs[0]
            .engines
            .iter()
            .find(|e| e.engine_kind == kind)
            .expect("entry");
        assert_eq!(e.support, Support::NotImplemented, "engine kind {kind}");
    }
    // One context per process: a second create is refused while the first lives; after drop it succeeds.
    assert!(matches!(
        NativeContext::create(lib.clone(), ContextConfig::default()),
        Err(NativeError::Call {
            op: "ctx_create",
            ..
        })
    ));
    drop(ctx);
    let again = NativeContext::create(lib, ContextConfig::default()).expect("ctx after drop");
    drop(again);
    std::fs::remove_dir_all(&dir).expect("cleanup");
}
