//! S4.12 slice 2, the XO's condition 2 (trust boundary): storage's loading of CP-012 through the provider C ABI.
//! - DENY: a CP-012 library whose sha256 is not the pinned one is refused before anything is loaded, and the start with
//!   it is refused naming the key.
//! - DENY: a library of any family other than `nv-stx.ec.v1` (the test family `nv-stx.test.xor.v1`, a record shape the
//!   loader can receive) is refused before its init runs.
//! - ALLOW: the pinned CP-012 library loads, reports scheme 0x8001 v1, and round-trips every Cauchy case of the golden
//!   fixture `schemas/records/fixtures/ext/cp-012/gf256-rs-records.v1.txt` (written by the independent
//!   `tools/fixture-ref/cp012_ref.py`), working in place on the caller's own buffers (no staging copy).
//! - The load line's `describe` field names the kernel the library runs: this build is CP-012's default one
//!   (`simd-active` on since 23 November 2026), so the best kernel this CPU runs, derived here from the CPU features.
//!
//! The library is CP-012's own crate built by a nested `cargo rustc --crate-type cdylib --features cabi-export`
//! (`--offline --locked`, as the S2.8 probe test builds the PDK probe), so this crate has no Cargo edge to CP-012 of any
//! kind (zero-plugin core). A build that cannot run is NO DATA, never a pass.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use nv_stx_object_io::pipeline::ec::CoderBufs;

use super::{CAbiError, LoadError, open};
use crate::ec::{EcLayout, EcProviderConfig, at_start};

/// CP-012's `nv-stx.ec.v1` library, built once per test binary.
pub(crate) fn cp012_library() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let target_dir = root.join("target/s412-cp012-cabi");
        let built = std::process::Command::new("cargo")
            .args([
                "rustc",
                "--offline",
                "--locked",
                "-p",
                "nv-stx-cp-012-ec",
                "--lib",
                "--features",
                "cabi-export",
                "--crate-type",
                "cdylib",
            ])
            .env("CARGO_TARGET_DIR", &target_dir)
            .current_dir(&root)
            .output()
            .unwrap_or_else(|e| panic!("harness: cargo did not start (NO DATA): {e}"));
        assert!(
            built.status.success(),
            "harness: the CP-012 library did not build (NO DATA): {}",
            String::from_utf8_lossy(&built.stderr)
        );
        let so = target_dir.join("debug/libnv_stx_cp_012_ec.so");
        assert!(
            so.is_file(),
            "harness: {} is missing (NO DATA)",
            so.display()
        );
        installed(&so);
        so
    })
}

/// The harness installs a test library as a deployment would: not group- or world-writable (the builder's umask 002
/// leaves cargo's output 0775, which storage refuses).
fn installed(so: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(so, std::fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("harness: cannot chmod {} (NO DATA): {e}", so.display()));
}

/// The SHA-256 of the file at `path`.
fn sha256_of(path: &Path) -> [u8; 32] {
    let bytes = std::fs::read(path).unwrap();
    let mut d = [0u8; 32];
    d.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes).as_ref());
    d
}

/// `[ec_provider]` pinning the CP-012 library.
pub(crate) fn cp012_provider() -> EcProviderConfig {
    let library = cp012_library().to_path_buf();
    let sha256 = sha256_of(&library);
    EcProviderConfig { library, sha256 }
}

/// The test fixture library of another family (this crate's example `ec_fixture_other_family`, built by `cargo test`).
fn other_family_library() -> PathBuf {
    let me = std::env::current_exe().unwrap();
    let so = me
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .join("examples/libec_fixture_other_family.so");
    assert!(
        so.is_file(),
        "NO DATA: {} is missing; build the examples with `cargo test -p nv-stx-storage`",
        so.display()
    );
    installed(&so);
    so
}

/// DENY: the CP-012 library under a pin one bit off is refused as a digest mismatch, before anything is loaded, and
/// the start with it is refused naming `ec_provider` and `EXT_PROVIDER_UNAVAILABLE`. PRESERVE: the same library under
/// its own pin loads.
#[test]
fn s412_a_cp012_library_whose_sha256_is_not_the_pinned_one_is_refused() {
    let good = cp012_provider();
    let mut bad = good.clone();
    bad.sha256[31] ^= 1;
    assert!(
        matches!(
            open(&bad),
            Err(LoadError::Refused(CAbiError::DigestMismatch))
        ),
        "{:?}",
        open(&bad).err()
    );
    let e = at_start(Some(EcLayout { k: 4, m: 2 }), Some(&bad)).unwrap_err();
    assert!(
        e.contains("ec_provider")
            && e.contains("EXT_PROVIDER_UNAVAILABLE")
            && e.contains("DigestMismatch"),
        "{e}"
    );
    assert!(open(&good).is_ok(), "PRESERVE: the pinned library loads");
}

/// The cp-012 SIMD A/B's attribution (22 November 2026): storage's load line names the EC kernel the loaded library
/// runs, read from the library itself through the provider's `describe`. The library this harness builds is CP-012's
/// default build, where `simd-active` is on (since the paired x86 + aarch64 A/B, 23 November 2026), so its kernel is
/// the best one this CPU runs: [`best_kernel_of_this_cpu`], derived here from std's CPU feature detection, not from
/// the library. The S4.12 text before it is unchanged.
#[test]
fn s412_the_load_line_names_the_kernel_the_library_runs() {
    let provider = cp012_provider();
    let kernel = best_kernel_of_this_cpu();
    if cfg!(target_arch = "aarch64") {
        assert_eq!(kernel, "neon", "NEON is mandatory on aarch64");
    }
    let want = format!(
        "CP-012 software erasure coding: coding_scheme 0x8001 matrix 1 \
         (registered, SEAM-04 owner ruling 21 Nov); kernel={kernel}"
    );
    assert_eq!(open(&provider).unwrap().describe(), want);
    let (loaded, logs) = crate::exec::tests::captured(|| super::load(&provider));
    assert!(loaded.is_ok(), "{:?}", loaded.err());
    let line = logs
        .lines()
        .find(|l| l.contains("the CP-012 provider is loaded"))
        .unwrap_or_else(|| panic!("NO DATA: no load line in {logs}"));
    assert!(line.contains(&format!("describe={want} ")), "{line}");
}

/// The kernel a default (`simd-active`) CP-012 library must report on this CPU, from the CPU features alone: the
/// first of gfni512 (AVX-512F + AVX-512BW + GFNI), gfni256 (AVX + AVX2 + GFNI) and avx2 on x86_64, neon on aarch64,
/// and scalar only on a CPU with none of them.
fn best_kernel_of_this_cpu() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::is_x86_feature_detected as has;
        if has!("avx512f") && has!("avx512bw") && has!("gfni") {
            return "gfni512";
        }
        if has!("avx") && has!("avx2") && has!("gfni") {
            return "gfni256";
        }
        if has!("avx2") {
            return "avx2";
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            return "neon";
        }
    }
    "scalar"
}

/// DENY: a well-formed provider library of another family, under its own correct pin, is refused as a family
/// mismatch: storage loads nv-stx.ec.v1 only, whatever else the loader could run.
#[test]
fn s412_storage_refuses_a_library_of_any_other_family() {
    let library = other_family_library();
    let sha256 = sha256_of(&library);
    let p = EcProviderConfig { library, sha256 };
    match open(&p) {
        Err(LoadError::Refused(CAbiError::Family(why))) => {
            assert!(
                why.contains("nv-stx.test.xor.v1") && why.contains("nv-stx.ec.v1"),
                "{why}"
            );
        }
        other => panic!("{:?}", other.err()),
    }
    let e = at_start(Some(EcLayout { k: 4, m: 2 }), Some(&p)).unwrap_err();
    assert!(e.contains("Family"), "{e}");
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn boxes(v: &[Vec<u8>]) -> Vec<Box<[u8]>> {
    v.iter().map(|b| b.clone().into_boxed_slice()).collect()
}

/// ALLOW: the pinned CP-012 library loads through storage's injection point, reports scheme 0x8001 v1, and for every
/// Cauchy case of the golden fixture computes the published parity byte for byte and rebuilds the data with each
/// single data fragment lost, and with the first min(k, m) lost. The outputs come back in the very buffers lent
/// (the provider wrote into the caller's memory: no staging copy on the host side).
#[test]
fn s412_the_pinned_cp012_library_round_trips_the_golden_fixture() {
    let coder = crate::ec::installed_coder(&cp012_provider()).unwrap();
    assert_eq!(coder.scheme(), (0x8001, 1));
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/fixtures/ext/cp-012/gf256-rs-records.v1.txt");
    let text = std::fs::read_to_string(&path).expect("the CP-012 fixture");
    let mut seen = Vec::new();
    for block in text.split("\n\n") {
        let fields: Vec<(&str, &str)> = block
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .filter_map(|l| l.split_once(" = "))
            .collect();
        let get = |n: &str| fields.iter().find(|(k, _)| *k == n).map(|f| f.1);
        let Some(case) = get("case") else { continue };
        if !(case.starts_with("cauchy-") || case == "one-byte-4+2" || case == "page-4+2") {
            continue;
        }
        let k: u8 = get("k").unwrap().parse().unwrap();
        let m: u8 = get("m").unwrap().parse().unwrap();
        let data: Vec<Vec<u8>> = get("data").unwrap().split(',').map(unhex).collect();
        let want: Vec<Vec<u8>> = get("parity").unwrap().split(',').map(unhex).collect();
        let len = data[0].len();
        let parity_out: Vec<Box<[u8]>> =
            (0..m).map(|_| vec![0u8; len].into_boxed_slice()).collect();
        let lent: Vec<usize> = parity_out.iter().map(|b| b.as_ptr() as usize).collect();
        let back = coder
            .encode(
                k,
                m,
                CoderBufs {
                    inputs: boxes(&data),
                    outputs: parity_out,
                },
            )
            .unwrap();
        let addrs: Vec<usize> = back.outputs.iter().map(|b| b.as_ptr() as usize).collect();
        assert_eq!(
            addrs, lent,
            "{case}: the parity came back in the lent buffers"
        );
        let parity: Vec<Vec<u8>> = back.outputs.iter().map(|b| b.to_vec()).collect();
        assert_eq!(parity, want, "{case}: parity");
        let all: Vec<Vec<u8>> = data.iter().chain(&want).cloned().collect();
        let n = usize::from(k) + usize::from(m);
        let mut patterns: Vec<Vec<usize>> = (0..usize::from(k)).map(|i| vec![i]).collect();
        patterns.push((0..usize::from(m.min(k))).collect());
        for lost in patterns {
            let present: u64 = (0..n)
                .filter(|i| !lost.contains(i))
                .fold(0u64, |p, i| p | 1 << i);
            let given: Vec<Vec<u8>> = (0..n)
                .filter(|i| !lost.contains(i))
                .map(|i| all[i].clone())
                .collect();
            let out: Vec<Box<[u8]>> = (0..k).map(|_| vec![0u8; len].into_boxed_slice()).collect();
            let back = coder
                .reconstruct(
                    k,
                    m,
                    present,
                    CoderBufs {
                        inputs: boxes(&given),
                        outputs: out,
                    },
                )
                .unwrap();
            let rebuilt: Vec<Vec<u8>> = back.outputs.iter().map(|b| b.to_vec()).collect();
            assert_eq!(rebuilt, data, "{case}: lost {lost:?}");
        }
        seen.push(case.to_owned());
    }
    assert_eq!(
        seen,
        [
            "cauchy-4+2",
            "cauchy-2+1",
            "cauchy-8+3",
            "cauchy-1+1",
            "one-byte-4+2",
            "page-4+2"
        ]
    );
    // DENY: a shape the family does not take is refused, explicitly, never answered with bytes
    let refused = coder.encode(
        4,
        2,
        CoderBufs {
            inputs: boxes(&[vec![1u8; 8], vec![2u8; 8], vec![3u8; 8]]),
            outputs: boxes(&[vec![0u8; 8], vec![0u8; 8]]),
        },
    );
    assert_eq!(
        refused.err().map(|e| e.code()),
        Some(nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE)
    );
}

/// A private copy of `from` at a fresh path next to the built CP-012 library (an exec mount, unlike a noexec /tmp), with
/// `mode`.
fn copy_with_mode(from: &Path, tag: &str, mode: u32) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let to = cp012_library()
        .parent()
        .unwrap()
        .join(format!("s412-ec-{}-{tag}.so", std::process::id()));
    let _ = std::fs::remove_file(&to);
    std::fs::copy(from, &to).unwrap();
    std::fs::set_permissions(&to, std::fs::Permissions::from_mode(mode)).unwrap();
    to
}

/// DENY (review HIGH-1): the pinned CP-012 library is refused, before anything of it is read or loaded, when it is
/// group- or world-writable: someone other than root or storage could rewrite it in place after the hash (same inode,
/// so the mapped-inode check would pass). PRESERVE: the same bytes at mode 0644, owned by this process, load. (A file
/// owned by another non-root uid cannot be made without root here; that arm is the same check's third clause.)
#[test]
fn s412_a_cp012_library_others_can_write_is_refused() {
    let pinned = cp012_provider().sha256;
    for (tag, mode) in [("g", 0o664), ("o", 0o646)] {
        let library = copy_with_mode(cp012_library(), tag, mode);
        let p = EcProviderConfig {
            library: library.clone(),
            sha256: pinned,
        };
        match open(&p) {
            Err(LoadError::Unsafe(why)) => assert!(why.contains("writable"), "{why}"),
            other => panic!("mode {mode:o}: {:?}", other.err()),
        }
        let e = at_start(Some(EcLayout { k: 4, m: 2 }), Some(&p)).unwrap_err();
        assert!(e.contains("ec_provider") && e.contains("writable"), "{e}");
        let _ = std::fs::remove_file(&library);
    }
    let library = copy_with_mode(cp012_library(), "ok", 0o644);
    let ok = open(&EcProviderConfig {
        library: library.clone(),
        sha256: pinned,
    });
    assert!(ok.is_ok(), "PRESERVE: {:?}", ok.err());
    let _ = std::fs::remove_file(&library);
}

/// The XO's requirement (12 Nov 2026): the bytes hashed are the bytes loaded. The library is opened once; then the path
/// is swapped to another library (a rename over it, as an attacker between the check and the load would). Loading the
/// opened descriptor still gives the pinned CP-012 coder (scheme 0x8001 v1, and it encodes); opening the path again now
/// gets the other library, which the pin refuses. A loader that re-opened the path would have loaded the swapped bytes
/// and been refused.
#[test]
fn s412_the_loader_loads_the_descriptor_it_hashed_not_the_path() {
    let pinned = cp012_provider().sha256;
    let path = copy_with_mode(cp012_library(), "swap", 0o644);
    let file = std::fs::File::open(&path).unwrap();
    let swapped = copy_with_mode(&other_family_library(), "swap-other", 0o644);
    std::fs::rename(&swapped, &path).unwrap();
    assert_ne!(
        sha256_of(&path),
        pinned,
        "harness: the path now names other bytes"
    );
    let coder = super::open_file(&file, &pinned).expect("the hashed descriptor loads");
    assert_eq!(
        nv_stx_object_io::pipeline::ec::ParityCoder::scheme(&coder),
        (0x8001, 1)
    );
    let bufs = CoderBufs {
        inputs: vec![
            vec![1u8; 64].into_boxed_slice(),
            vec![2u8; 64].into_boxed_slice(),
        ],
        outputs: vec![vec![0u8; 64].into_boxed_slice()],
    };
    let out = nv_stx_object_io::pipeline::ec::ParityCoder::encode(&coder, 2, 1, bufs)
        .expect("the pinned coder encodes");
    assert_ne!(&*out.outputs[0], &[0u8; 64][..], "parity was written");
    assert!(
        matches!(
            open(&EcProviderConfig {
                library: path.clone(),
                sha256: pinned,
            }),
            Err(LoadError::Refused(CAbiError::DigestMismatch))
        ),
        "the swapped path is refused by the pin"
    );
    let _ = std::fs::remove_file(&path);
}
