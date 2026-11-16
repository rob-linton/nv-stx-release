//! CT-NVP-04 against the real CMake-built C++ null-backend shim (S4.13 slice 5): CP-015's claimed open through a
//! `NativeContext`. `#[ignore]`: needs `NVSTX_SHIM_LIB` (as nv-stx-nvidia's `live_api`); without it the test is NO
//! DATA (it panics with that text when forced). Results are SIMULATED (null backend), never card evidence.
//! DENY: no delegation refuses the open and the context's `open_device` (the one path to the shim's `dev_open`) is
//! never called; ALLOW: a `Use` delegation opens `nvstx_null0` and a DMA engine opens on it.
#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_cp_015_nvidia_transport::claim::{ClaimError, ClaimedDevice, DeviceOpener};
use nv_stx_nvidia::{
    AdmittedArtifact, ContextConfig, Device, Engine, EngineConfig, EngineKind, NativeContext,
    NativeError, NodeMode, ShimLibrary, SignatureState,
};
use nv_stx_platform::ownership::{
    ActorRef, DelegatedRights, NvpError, OwnerId, PlatformResourceKind, Registry, RegistryGuard,
    ResourceId,
};

const FN0: &str = "fn/0000:03:00.0";
const CP015: ActorRef = ActorRef {
    owner: OwnerId::NVSTX,
};

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Installs a 0755 copy of `NVSTX_SHIM_LIB` and loads it in Development mode (as nv-stx-nvidia's `live_api`).
fn load() -> Arc<ShimLibrary> {
    use std::os::unix::fs::PermissionsExt;
    let built =
        PathBuf::from(std::env::var("NVSTX_SHIM_LIB").expect("NVSTX_SHIM_LIB unset: NO DATA"));
    let bytes = std::fs::read(&built).expect("read shim");
    let pins_file =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../native/nvidia-shim/vendor-pins.toml");
    let pins = sha256(&std::fs::read(pins_file).expect("read vendor-pins.toml"));
    let dir = std::env::temp_dir().join(format!("nvstx-claim-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let p = dir.join("libnvstx_nvidia_shim.so.1");
    std::fs::write(&p, &bytes).expect("install copy");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let a = AdmittedArtifact {
        path: p,
        sha256: sha256(&bytes),
        signature: SignatureState::UnsignedDevelopment,
        vendor_pins_digest: pins,
    };
    ShimLibrary::load(&a, NodeMode::Development).expect("development load")
}

/// The real context, with its `open_device` calls counted.
struct Counted<'a> {
    ctx: &'a NativeContext,
    opens: AtomicU32,
}

impl DeviceOpener for Counted<'_> {
    type Device = Arc<Device>;

    fn open_device(&self, name: &str) -> Result<Arc<Device>, NativeError> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        self.ctx.open_device(name)
    }
}

#[test]
#[ignore = "needs NVSTX_SHIM_LIB (the C++ null-backend shim)"]
fn live_claim_deny_never_opens_and_allow_opens_the_null_device() {
    let ctx = NativeContext::create(
        load(),
        ContextConfig {
            development_mode: true,
            ..ContextConfig::default()
        },
    )
    .expect("context");
    let f = ResourceId::new(FN0).expect("resource");
    let g = RegistryGuard::new(Registry::default());
    g.update(|r| {
        r.assign(
            PlatformResourceKind::NetworkFunction,
            &f,
            OwnerId::PLATFORM_OS,
        )
        .map(|_| ())
    })
    .expect("assign");

    // DENY: the device the shim would open (`nvstx_null0`) is refused by the guard, and the context is never asked
    let counted = Counted {
        ctx: &ctx,
        opens: AtomicU32::new(0),
    };
    assert_eq!(
        ClaimedDevice::open(&counted, &g, &CP015, FN0, "nvstx_null0").err(),
        Some(ClaimError::Ownership(NvpError::NotDelegated))
    );
    assert_eq!(counted.opens.load(Ordering::SeqCst), 0);

    // ALLOW: platform-os delegates Use to nv-stx; the real context opens the null device and an engine opens on it
    g.update(|r| {
        r.delegate(
            PlatformResourceKind::NetworkFunction,
            &f,
            OwnerId::PLATFORM_OS,
            OwnerId::NVSTX,
            DelegatedRights::Use,
        )
    })
    .expect("delegate");
    let c = ClaimedDevice::open(&ctx, &g, &CP015, FN0, "nvstx_null0").expect("claimed open");
    assert_eq!(c.proof().registry_generation, 2);
    Engine::open(c.device(), EngineKind::Dma, EngineConfig::default()).expect("dma engine");
}
