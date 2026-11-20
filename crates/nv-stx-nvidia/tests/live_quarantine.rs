//! Part B3b live quarantine test (plan R8b): against the FAULT_INJECTION null-backend shim with
//! NVSTX_FAULT_PLAN="complete=withhold_quiesced" (set by native/nvidia-shim/tools/qualify.sh, which also points
//! NVSTX_SHIM_LIB_FI at the build-fi library). Its own test binary: a quarantined region keeps the process's one
//! context alive by design. NO DATA without NVSTX_SHIM_LIB_FI. Results are SIMULATED.
//! SEAM-10 INV-FFI-06/-09 (CT-FFI-09): a completion without QUIESCED never releases the memory; dropping the Region
//! afterwards quarantines it instead of freeing it; a fresh region on the same device still works (paired).
#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::path::{Path, PathBuf};
use std::sync::Arc;

use nv_stx_nvidia::{
    Access, AdmittedArtifact, Completion, ContextConfig, Engine, EngineConfig, EngineKind,
    NativeContext, NativeError, NodeMode, Op, OwnedBuffer, OwnerTag, Region, RegistrableMemory,
    ShimLibrary, SignatureState, build_flags,
};

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

#[test]
#[ignore = "needs NVSTX_SHIM_LIB_FI and NVSTX_FAULT_PLAN; run by native/nvidia-shim/tools/qualify.sh"]
fn live_withheld_quiesced_quarantines_memory() {
    use std::os::unix::fs::PermissionsExt;
    let built = PathBuf::from(
        std::env::var("NVSTX_SHIM_LIB_FI").expect("NVSTX_SHIM_LIB_FI unset: NO DATA"),
    );
    assert!(
        std::env::var("NVSTX_FAULT_PLAN").is_ok_and(|p| p.contains("withhold_quiesced")),
        "NO DATA: no fault plan"
    );
    let bytes = std::fs::read(&built).expect("read shim");
    let pins_file =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../native/nvidia-shim/vendor-pins.toml");
    let pins = sha256(&std::fs::read(pins_file).expect("read vendor-pins.toml"));
    let dir = std::env::temp_dir().join(format!("nvstx-quarantine-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let p = dir.join("libnvstx_nvidia_shim.so.1");
    std::fs::write(&p, &bytes).expect("install copy");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let lib = ShimLibrary::load(
        &AdmittedArtifact {
            path: p,
            sha256: sha256(&bytes),
            signature: SignatureState::UnsignedDevelopment,
            vendor_pins_digest: pins,
        },
        NodeMode::Development,
    )
    .expect("development load");
    assert!(
        lib.build_info().build_flags & build_flags::FAULT_INJECTION != 0,
        "not the FI build: NO DATA"
    );
    let c = NativeContext::create(
        lib,
        ContextConfig {
            development_mode: true,
            on_fail_stop: nv_stx_nvidia::FailStopPolicy::Latch, // a harness observes the latch
            ..ContextConfig::default()
        },
    )
    .expect("context");
    let dev = c.open_device("nvstx_null0").expect("device");
    let owner = OwnerTag(9);
    let mem_a = Arc::new(OwnedBuffer::new(4096).expect("buffer"));
    let mem_b = Arc::new(OwnedBuffer::new(4096).expect("buffer"));
    let a = Region::register(
        &dev,
        mem_a.clone() as Arc<dyn RegistrableMemory>,
        Access::LOCAL_RW,
        owner,
    )
    .expect("a");
    let b = Region::register(
        &dev,
        mem_b.clone() as Arc<dyn RegistrableMemory>,
        Access::LOCAL_RW,
        owner,
    )
    .expect("b");
    let mut e = Engine::open(&dev, EngineKind::Dma, EngineConfig::default()).expect("engine");
    assert!(c.ready(), "a fresh context is ready");
    let t = e
        .submit(
            owner,
            1,
            Op::DmaCopy {
                src: a.range(0, 64).expect("r"),
                dst: b.range(0, 64).expect("r"),
            },
        )
        .expect("submit");
    let mut out = Vec::new();
    e.poll(&mut out, 8).expect("poll");
    // Status 0 but no QUIESCED: not success, and the device may still reach the memory.
    assert!(
        matches!(out.as_slice(), [Completion::Failed { task, quiesced: false, .. }] if *task == t)
    );
    assert_eq!(e.in_flight(), 0);
    assert_eq!((a.pinned(), b.pinned()), (1, 1)); // still pinned: never released
    assert_eq!(c.quarantined_bytes(), 8192); // both regions' memory, held forever
    // CT-FFI-10 (S0.9 task 5): no quiescence proof fail-stops the engine and closes readiness; no new work is
    // accepted on it or on a fresh engine of the same context (fail closed until the process restarts).
    assert!(!c.ready());
    let op = || Op::DmaCopy {
        src: a.range(64, 64).expect("r"),
        dst: b.range(64, 64).expect("r"),
    };
    assert!(matches!(
        e.submit(owner, 2, op()),
        Err(NativeError::FailStopped)
    ));
    let mut e2 = Engine::open(&dev, EngineKind::Dma, EngineConfig::default()).expect("engine 2");
    assert!(matches!(
        e2.submit(owner, 3, op()),
        Err(NativeError::FailStopped)
    ));
    drop(e2);
    let strong_before = Arc::strong_count(&mem_a);
    drop(a);
    drop(b);
    // Dropping the Regions frees nothing: the quarantine still owns the registration and memory.
    assert_eq!(Arc::strong_count(&mem_a), strong_before);
    assert!(Arc::strong_count(&mem_b) >= 2);
    // Paired positive: the device still serves a fresh, unpinned region (registration and CPU access work).
    let mut fresh = Region::register(
        &dev,
        Arc::new(OwnedBuffer::new(4096).expect("b")),
        Access::LOCAL_RW,
        owner,
    )
    .expect("fresh region");
    fresh.write(0, b"ok").expect("write fresh");
    let mut got = [0u8; 2];
    fresh.read(0, &mut got).expect("read fresh");
    assert_eq!(&got, b"ok");
}
