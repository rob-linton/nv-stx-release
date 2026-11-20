//! Part B3b live API test (plan R8): the safe Device/Region/Engine API against the real CMake-built null-backend shim
//! (C++, B1/B3a contract), not a Rust mock. `#[ignore]`: run by native/nvidia-shim/tools/qualify.sh with
//! NVSTX_SHIM_LIB set; without it the test is NO DATA (it panics with that text when forced). Results are SIMULATED.
//! CT IDs: CT-FFI-07 (validation, Rust and native), CT-FFI-08 (BUSY), CT-FFI-09 (one completion, QUIESCED).
//! Each refusal is paired with the accepted case on the same objects.
#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::path::{Path, PathBuf};
use std::sync::Arc;

use nv_stx_nvidia::{
    Access, AdmittedArtifact, Codec, Completion, ContextConfig, EC_MATRIX_CAUCHY_GF256, Engine,
    EngineConfig, EngineKind, FenceMode, FenceOutcome, NativeContext, NativeError, NodeMode, Op,
    OwnedBuffer, OwnerTag, Region, RegistrableMemory, ShimLibrary, ShimStatus, SignatureState,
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

fn ctx(lib: Arc<ShimLibrary>) -> NativeContext {
    NativeContext::create(
        lib,
        ContextConfig {
            development_mode: true,
            on_fail_stop: nv_stx_nvidia::FailStopPolicy::Latch, // a harness observes the latch
            ..ContextConfig::default()
        },
    )
    .expect("context")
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

fn shim_status(r: Result<impl std::fmt::Debug, NativeError>) -> Option<ShimStatus> {
    match r {
        Err(NativeError::Call { error, .. }) => Some(error.status),
        _ => None,
    }
}

#[test]
#[ignore = "needs NVSTX_SHIM_LIB; run by native/nvidia-shim/tools/qualify.sh"]
fn live_api_regions_engines_tasks() {
    let c = ctx(load("api"));
    let dev = c.open_device("nvstx_null0").expect("device");
    assert!(c.open_device("mlx5_0").is_err());
    let owner = OwnerTag(42);

    // ---- DMA: copy, one completion, QUIESCED, bytes_out; CPU access BUSY while pinned.
    let mut a = Region::register(&dev, buf(4096), Access::LOCAL_RW, owner).expect("region a");
    let mut b = Region::register(&dev, buf(4096), Access::LOCAL_RW, owner).expect("region b");
    let pattern: Vec<u8> = (0..256u32).map(|i| (i * 7) as u8).collect();
    a.write(100, &pattern).expect("write a");
    let mut dma = Engine::open(&dev, EngineKind::Dma, EngineConfig::default()).expect("dma engine");
    let t = dma
        .submit(
            owner,
            1,
            Op::DmaCopy {
                src: a.range(100, 256).expect("r"),
                dst: b.range(0, 256).expect("r"),
            },
        )
        .expect("submit");
    assert_eq!((dma.in_flight(), a.pinned(), b.pinned()), (1, 1, 1));
    assert_eq!(a.write(0, &[1]).err(), Some(NativeError::Busy)); // pinned: no CPU access
    let done = drain(&mut dma);
    assert_eq!(
        done,
        vec![Completion::Ok {
            task: t,
            correlation: 1,
            bytes_out: 256
        }]
    );
    assert_eq!((dma.in_flight(), a.pinned(), b.pinned()), (0, 0, 0));
    let mut got = vec![0u8; 256];
    b.read(0, &mut got).expect("read b");
    assert_eq!(got, pattern); // the copy really happened; CPU access works again once released

    // ---- Rust-side checks before any native call (INV-FFI-05), each paired with the accepted range above.
    assert_eq!(a.range(4000, 97).err(), Some(NativeError::OutOfBounds));
    assert_eq!(a.range(u64::MAX, 2).err(), Some(NativeError::OutOfBounds));
    assert_eq!(a.range(0, 0).err(), Some(NativeError::OutOfBounds));
    assert!(a.range(4000, 96).is_ok());
    assert!(matches!(
        dma.submit(
            owner,
            2,
            Op::DmaCopy {
                src: a.range(0, 64).expect("r"),
                dst: b.range(0, 32).expect("r")
            }
        ),
        Err(NativeError::InvalidOp(_))
    ));
    // Native owner check (INV-FFI-18): a foreign tag is refused, nothing pinned; the right tag is accepted (above).
    assert_eq!(
        shim_status(dma.submit(
            OwnerTag(43),
            3,
            Op::DmaCopy {
                src: a.range(0, 64).expect("r"),
                dst: b.range(0, 64).expect("r")
            }
        )),
        Some(ShimStatus::OwnerMismatch)
    );
    assert_eq!((dma.in_flight(), a.pinned()), (0, 0));

    // ---- relabel: BUSY with a task outstanding, accepted when idle (CT-FFI-08).
    let _t = dma
        .submit(
            owner,
            4,
            Op::DmaCopy {
                src: a.range(0, 64).expect("r"),
                dst: b.range(0, 64).expect("r"),
            },
        )
        .expect("submit");
    assert_eq!(shim_status(a.relabel(OwnerTag(7))), Some(ShimStatus::Busy));
    assert_eq!(drain(&mut dma).len(), 1);
    a.relabel(OwnerTag(7)).expect("relabel idle");
    assert_eq!(a.owner(), OwnerTag(7));
    a.relabel(owner).expect("relabel back");

    // ---- cancel: a queued task completes CANCELLED (QUIESCED, so released), exactly once.
    let tc = dma
        .submit(
            owner,
            5,
            Op::DmaCopy {
                src: a.range(0, 64).expect("r"),
                dst: b.range(0, 64).expect("r"),
            },
        )
        .expect("submit");
    dma.cancel(tc).expect("cancel queued");
    let done = drain(&mut dma);
    assert!(matches!(
        done.as_slice(),
        [Completion::Failed { task, correlation: 5, status: ShimStatus::Cancelled, quiesced: true }] if *task == tc
    ));
    assert_eq!(
        (dma.in_flight(), a.pinned(), c.quarantined_bytes()),
        (0, 0, 0)
    );

    // ---- one registration per byte (S16): the same memory twice is refused; once released, it registers again.
    let shared: Arc<dyn RegistrableMemory> = buf(4096);
    let first = Region::register(&dev, shared.clone(), Access::LOCAL_RW, owner)
        .expect("first registration");
    assert!(matches!(
        Region::register(&dev, shared.clone(), Access::LOCAL_RW, owner),
        Err(NativeError::InvalidOp(_))
    ));
    drop(first); // idle: deregistered, window released
    let again = Region::register(&dev, shared.clone(), Access::LOCAL_RW, owner)
        .expect("re-registration after drop");
    drop(again);

    // ---- fence: proven on the null backend.
    assert_eq!(
        dma.fence(FenceMode::Drain).expect("fence"),
        FenceOutcome::Fenced
    );

    // ---- EC: encode k=2, m=1 over 64-byte blocks, then rebuild a lost data block from data1 + parity.
    let mut ec = Engine::open(&dev, EngineKind::Ec, EngineConfig::default()).expect("ec engine");
    let mut blocks = Region::register(&dev, buf(4 * 64), Access::LOCAL_RW, owner).expect("blocks");
    let d0: Vec<u8> = (0..64u32).map(|i| (i * 3 + 1) as u8).collect();
    let d1: Vec<u8> = (0..64u32).map(|i| (255 - i) as u8).collect();
    blocks.write(0, &d0).expect("w");
    blocks.write(64, &d1).expect("w");
    let te = ec
        .submit(
            owner,
            6,
            Op::EcEncode {
                k: 2,
                m: 1,
                block_size: 64,
                matrix: EC_MATRIX_CAUCHY_GF256,
                data: vec![
                    blocks.range(0, 64).expect("r"),
                    blocks.range(64, 64).expect("r"),
                ],
                parity: vec![blocks.range(128, 64).expect("r")],
            },
        )
        .expect("encode");
    assert_eq!(
        drain(&mut ec),
        vec![Completion::Ok {
            task: te,
            correlation: 6,
            bytes_out: 64
        }]
    );
    let td = ec
        .submit(
            owner,
            7,
            Op::EcDecode {
                k: 2,
                m: 1,
                block_size: 64,
                matrix: EC_MATRIX_CAUCHY_GF256,
                present: 0b110, // blocks 1 (data1) and 2 (parity)
                target: 0b001,  // rebuild data0
                available: vec![
                    blocks.range(64, 64).expect("r"),
                    blocks.range(128, 64).expect("r"),
                ],
                out: vec![blocks.range(192, 64).expect("r")],
            },
        )
        .expect("decode");
    assert_eq!(
        drain(&mut ec),
        vec![Completion::Ok {
            task: td,
            correlation: 7,
            bytes_out: 64
        }]
    );
    let mut rebuilt = vec![0u8; 64];
    blocks.read(192, &mut rebuilt).expect("read");
    assert_eq!(rebuilt, d0);
    // An op for another engine kind is refused in Rust (paired with the accepted EC ops above).
    assert!(matches!(
        ec.submit(
            owner,
            8,
            Op::DmaCopy {
                src: blocks.range(0, 64).expect("r"),
                dst: blocks.range(192, 64).expect("r")
            }
        ),
        Err(NativeError::InvalidOp(_))
    ));

    // ---- DECOMPRESS: a raw DEFLATE stored block and an LZ4 literal-only block; wrong expected_out is DATA_INTEGRITY.
    let mut dz = Engine::open(&dev, EngineKind::Decompress, EngineConfig::default())
        .expect("decompress engine");
    let mut io = Region::register(&dev, buf(4096), Access::LOCAL_RW, owner).expect("io");
    let deflate = [0x01u8, 0x05, 0x00, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o']; // BFINAL stored, LEN 5
    io.write(0, &deflate).expect("w");
    let tz = dz
        .submit(
            owner,
            9,
            Op::Decompress {
                codec: Codec::Deflate,
                src: io.range(0, deflate.len() as u64).expect("r"),
                dst: io.range(1024, 64).expect("r"),
                expected_out: 5,
            },
        )
        .expect("submit");
    assert_eq!(
        drain(&mut dz),
        vec![Completion::Ok {
            task: tz,
            correlation: 9,
            bytes_out: 5
        }]
    );
    let mut out = [0u8; 5];
    io.read(1024, &mut out).expect("read");
    assert_eq!(&out, b"hello");
    let lz4 = [0x50u8, b'w', b'o', b'r', b'l', b'd']; // one literal-only sequence of 5 bytes
    io.write(16, &lz4).expect("w");
    let tl = dz
        .submit(
            owner,
            10,
            Op::Decompress {
                codec: Codec::Lz4,
                src: io.range(16, lz4.len() as u64).expect("r"),
                dst: io.range(2048, 64).expect("r"),
                expected_out: 6,
            },
        )
        .expect("submit");
    assert!(matches!(
        drain(&mut dz).as_slice(),
        [Completion::Failed { task, correlation: 10, status: ShimStatus::DataIntegrity, quiesced: true }] if *task == tl
    ));
    assert_eq!((io.pinned(), c.quarantined_bytes()), (0, 0)); // a QUIESCED failure releases, never quarantines
}
