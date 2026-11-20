//! S0.9 task 3 live test: the cuObject server engine through the safe API against the real CMake-built
//! null-backend shim (C++), not a Rust mock. `#[ignore]`: needs NVSTX_SHIM_LIB (the built
//! `libnvstx_nvidia_shim.so.1.0.0`); without it the test is NO DATA (it panics with that text when forced). Results
//! are SIMULATED: the null engine completes accepted tasks QUIESCED with bytes_out == length and moves no byte.
//! CT IDs: CT-FFI-21 (off-card half: 1 GiB - 1 over 10 ranges completes before 1 GiB + 1 and 11 ranges are refused
//! with LIMIT_EXCEEDED and no completion), CT-FFI-35 (off-card half: a second task on an outstanding token is BUSY,
//! accepted again once the first is reaped). Each refusal is paired with the accepted case on the same engine.
#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nv_stx_nvidia::{
    Access, AdmittedArtifact, CUOBJ_MAX_TASK_BYTES, Completion, ContextConfig, CuObjToken, Engine,
    EngineConfig, EngineKind, NativeContext, NativeError, NodeMode, Op, OwnedBuffer, OwnerTag,
    Region, RegistrableMemory, ShimLibrary, ShimStatus, SignatureState,
};

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Installs a 0755 copy of `NVSTX_SHIM_LIB` and loads it in Development mode.
fn load(tag: &str) -> Arc<ShimLibrary> {
    use std::os::unix::fs::PermissionsExt;
    let built =
        PathBuf::from(std::env::var("NVSTX_SHIM_LIB").expect("NVSTX_SHIM_LIB unset: NO DATA"));
    let bytes = std::fs::read(&built).expect("read shim");
    let pins_file =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../native/nvidia-shim/vendor-pins.toml");
    let pins = sha256(&std::fs::read(pins_file).expect("read vendor-pins.toml"));
    let dir = std::env::temp_dir().join(format!("nvstx-{tag}-{}", std::process::id()));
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

fn buf(len: usize) -> Arc<dyn RegistrableMemory> {
    Arc::new(OwnedBuffer::new(len).expect("buffer"))
}

fn drain(e: &mut Engine) -> Vec<Completion> {
    let mut out = Vec::new();
    for _ in 0..16 {
        if e.poll(&mut out, 64).expect("poll") == 0 && e.in_flight() == 0 {
            break;
        }
    }
    out
}

fn shim_status<T>(r: Result<T, NativeError>) -> Option<ShimStatus> {
    match r {
        Err(NativeError::Call { error, .. }) => Some(error.status),
        _ => None,
    }
}

fn p5(addr: u64, size: u32) -> CuObjToken {
    CuObjToken::new(format!(
        "{addr:016x}:{size:08x}:0000abcd:0000:00c0de:0:00000000000000000000000000000000"
    ))
    .expect("P-5 token")
}

#[test]
#[ignore = "needs NVSTX_SHIM_LIB; run with the CMake-built null shim"]
fn live_cuobj_limits_and_one_task_per_token() {
    let lib = load("cuobj");
    assert!(lib.build_info().abi_minor >= 1, "the shim is ABI 1.1");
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
    let owner = OwnerTag(7);
    let endpoint: SocketAddr = "192.0.2.7:4242".parse().expect("endpoint");

    // ---- open: the endpoint is required, and checked in Rust first (paired with the accepted open).
    assert!(matches!(
        Engine::open(&dev, EngineKind::CuObjServer, EngineConfig::default()),
        Err(NativeError::InvalidOp(_))
    ));
    let unspecified: SocketAddr = "0.0.0.0:4242".parse().expect("addr");
    assert!(matches!(
        Engine::open_cuobj_server(&dev, EngineConfig::default(), unspecified),
        Err(NativeError::InvalidOp(_))
    ));
    let mut eng =
        Engine::open_cuobj_server(&dev, EngineConfig::default(), endpoint).expect("cuobj engine");
    assert_eq!(eng.kind(), EngineKind::CuObjServer);

    // ---- CT-FFI-21: 1 GiB - 1 over 10 ranges completes (SIMULATED), then the over-limit calls are refused.
    let gib = CUOBJ_MAX_TASK_BYTES;
    let big = Region::register(
        &dev,
        buf(usize::try_from(gib + 65536).expect("usize")),
        Access::LOCAL_RW,
        owner,
    )
    .expect("1 GiB region");
    let tok = p5(0x7f00_0000_0000, 0x5000_0000);
    let ranges = |total: u64, n: u64| {
        let mut v = Vec::new();
        let p = total / n;
        for i in 0..n {
            let len = if i + 1 < n { p } else { total - (n - 1) * p };
            v.push(big.range(i * p, len).expect("range"));
        }
        v
    };
    let t = eng
        .submit(
            owner,
            1,
            Op::CuObjPush {
                token: &tok,
                remote_offset: 0,
                length: gib - 1,
                local: ranges(gib - 1, 10),
            },
        )
        .expect("1 GiB - 1 over 10 ranges");
    assert_eq!(
        drain(&mut eng),
        vec![Completion::Ok {
            task: t,
            correlation: 1,
            bytes_out: gib - 1
        }]
    );
    assert!(matches!(
        eng.submit(
            owner,
            2,
            Op::CuObjPush {
                token: &tok,
                remote_offset: 0,
                length: gib + 1,
                local: ranges(gib + 1, 10),
            },
        ),
        Err(NativeError::LimitExceeded(_))
    ));
    assert!(matches!(
        eng.submit(
            owner,
            3,
            Op::CuObjPull {
                token: &tok,
                remote_offset: 0,
                length: 11 * 4096,
                local: ranges(11 * 4096, 11),
            },
        ),
        Err(NativeError::LimitExceeded(_))
    ));
    assert_eq!(eng.in_flight(), 0);
    assert!(drain(&mut eng).is_empty()); // no completion for a refused task
    // A token whose window is outside its region is refused in Rust (rule 8).
    let small = p5(0x1000, 8192);
    assert!(matches!(
        eng.submit(
            owner,
            4,
            Op::CuObjPush {
                token: &small,
                remote_offset: 4097,
                length: 4096,
                local: vec![big.range(0, 4096).expect("r")],
            },
        ),
        Err(NativeError::InvalidOp(_))
    ));
    // An opaque (non-P-5) token never becomes a CuObjToken.
    assert!(CuObjToken::new(vec![b'a'; 80]).is_err());

    // ---- CT-FFI-35: a second task on an outstanding token is BUSY in the shim; another token is unaffected; once
    // the first is reaped the token is accepted again.
    let other = p5(0x2000_0000, 65536);
    let first = eng
        .submit(
            owner,
            10,
            Op::CuObjPush {
                token: &small,
                remote_offset: 0,
                length: 4096,
                local: vec![big.range(0, 4096).expect("r")],
            },
        )
        .expect("first task");
    let copy = small.clone(); // a copied token is the same token
    assert_eq!(
        shim_status(eng.submit(
            owner,
            11,
            Op::CuObjPull {
                token: &copy,
                remote_offset: 4096,
                length: 4096,
                local: vec![big.range(8192, 4096).expect("r")],
            },
        )),
        Some(ShimStatus::Busy)
    );
    let second = eng
        .submit(
            owner,
            12,
            Op::CuObjPull {
                token: &other,
                remote_offset: 0,
                length: 4096,
                local: vec![big.range(8192, 4096).expect("r")],
            },
        )
        .expect("another token");
    let done = drain(&mut eng);
    assert_eq!(done.len(), 2);
    assert!(done.contains(&Completion::Ok {
        task: first,
        correlation: 10,
        bytes_out: 4096
    }));
    assert!(done.contains(&Completion::Ok {
        task: second,
        correlation: 12,
        bytes_out: 4096
    }));
    eng.submit(
        owner,
        13,
        Op::CuObjPull {
            token: &copy,
            remote_offset: 4096,
            length: 4096,
            local: vec![big.range(8192, 4096).expect("r")],
        },
    )
    .expect("the token is free again");
    assert_eq!(drain(&mut eng).len(), 1);
    assert_eq!(eng.in_flight(), 0);
}
