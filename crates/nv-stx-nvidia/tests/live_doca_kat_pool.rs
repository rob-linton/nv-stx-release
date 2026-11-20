//! `doca-kat --pool-bytes` (WP-M0-09 task 2): the spec parser (always run) and the null-backend control of the pool
//! probe (`#[ignore]`: needs NVSTX_SHIM_LIB, the built `libnvstx_nvidia_shim.so.1.0.0`). The example's own source
//! is compiled in, so the card run and this control execute the same code.

#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

#[path = "../examples/doca-kat/pool.rs"]
mod pool;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use nv_stx_nvidia::{
    AdmittedArtifact, ContextConfig, NativeContext, NodeMode, RegistrationBudget, ShimLibrary,
    SignatureState,
};

/// ALLOW: TOTAL alone (one region up to 64 MiB) and TOTAL:REGION. DENY: zero, REGION > TOTAL, too many regions,
/// not a number.
#[test]
fn doca_kat_pool_spec() {
    assert_eq!(pool::parse_spec("4096"), Ok((4096, 4096)));
    assert_eq!(pool::parse_spec("1073741824"), Ok((1 << 30, 64 << 20)));
    assert_eq!(pool::parse_spec("10:4"), Ok((10, 4)));
    for bad in ["0", "4:0", "4:8", "1048576:1", "4GiB", "", "4:"] {
        assert!(pool::parse_spec(bad).is_err(), "{bad} accepted");
    }
    assert_eq!(
        pool::parse_spec(&format!("{}:1", pool::MAX_REGIONS)),
        Ok((pool::MAX_REGIONS, 1))
    );
}

fn load_null(max_regions: u32) -> NativeContext {
    use std::os::unix::fs::PermissionsExt;
    let built =
        PathBuf::from(std::env::var("NVSTX_SHIM_LIB").expect("NVSTX_SHIM_LIB unset: NO DATA"));
    let bytes = std::fs::read(&built).expect("read shim");
    let pins = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../native/nvidia-shim/vendor-pins.toml"),
    )
    .expect("vendor-pins.toml");
    let dir = std::env::temp_dir().join(format!("nvstx-pool-{}-{max_regions}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let p = dir.join("libnvstx_nvidia_shim.so.1");
    std::fs::write(&p, &bytes).expect("install copy");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let sha = |b: &[u8]| {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
        let mut o = [0u8; 32];
        o.copy_from_slice(d.as_ref());
        o
    };
    let a = AdmittedArtifact {
        sha256: sha(&bytes),
        path: p,
        signature: SignatureState::UnsignedDevelopment,
        vendor_pins_digest: sha(&pins),
    };
    let lib = ShimLibrary::load(&a, NodeMode::Development).expect("development load");
    NativeContext::create(
        lib,
        ContextConfig {
            development_mode: true,
            max_regions,
            on_fail_stop: nv_stx_nvidia::FailStopPolicy::Latch, // a harness observes the latch
            ..ContextConfig::default()
        },
    )
    .expect("context")
}

fn limited(limit: u64) -> RegistrationBudget {
    RegistrationBudget {
        memlock_soft: Some(limit),
        locked_bytes: 0,
        pinned_bytes: 0,
        cap_ipc_lock: false,
        page_size: 4096,
    }
}

/// The control (SIMULATED, null backend), one case per outcome of the pool line: the real budget admits and every
/// region registers (the null backend pins nothing: delta 0); a small limit refuses before anything registers; an
/// unreadable budget is NO DATA; a registration the device refuses after the budget admitted the pool (the
/// context's region table, 4 slots, is full) is a failure. One context: the shim allows one per process.
#[test]
#[ignore = "needs NVSTX_SHIM_LIB; run with the other live tests"]
fn doca_kat_pool_null_backend_control() {
    let c = load_null(4);
    let dev: Arc<_> = c.open_device("nvstx_null0").expect("device");
    let o = pool::run_pool(&dev, 4 << 20, 1 << 20, &pool::read_budget);
    assert!(o.admitted && !o.failed && !o.no_data, "{o:?}");
    assert_eq!((o.regions, o.registered_regions), (4, 4));
    assert_eq!(
        (o.registered_bytes, o.pinned_need_bytes),
        (4 << 20, 4 << 20)
    );
    assert_eq!(
        o.pinned_delta_bytes,
        Some(0),
        "the null backend pins nothing"
    );

    let o = pool::run_pool(&dev, 4 << 20, 1 << 20, &|| Ok(limited(3 << 20)));
    assert!(!o.admitted && !o.failed, "{o:?}");
    assert_eq!(o.registered_regions, 0);
    let u = o.unfit.expect("unfit");
    assert_eq!((u.need_bytes, u.limit_bytes), (4 << 20, 3 << 20));
    let o = pool::run_pool(&dev, 3 << 20, 1 << 20, &|| Ok(limited(3 << 20)));
    assert!(
        o.admitted && o.registered_regions == 3,
        "the exact limit fits: {o:?}"
    );

    let o = pool::run_pool(&dev, 4096, 4096, &|| Err("no /proc".to_owned()));
    assert!(
        o.no_data && !o.admitted && o.registered_regions == 0,
        "{o:?}"
    );

    // five regions against a table of four: the fifth registration is refused after every earlier pool released
    let o = pool::run_pool(&dev, 5 << 20, 1 << 20, &|| Ok(limited(u64::MAX)));
    assert!(o.admitted && o.failed, "{o:?}");
    assert_eq!(o.registered_regions, 4);
    assert!(
        o.error
            .as_deref()
            .is_some_and(|e| e.starts_with("region 4:")),
        "{o:?}"
    );
    assert_eq!(c.quarantined_bytes(), 0);
}
