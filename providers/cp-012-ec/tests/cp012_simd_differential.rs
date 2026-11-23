//! The cp-012 SIMD kernels against the scalar kernel, byte for byte (XO GO of 17 November 2026; SEAM-16 §3.32 R-J:
//! every CP-012 implementation gives the same bytes). The oracle is the scalar kernel, `Kernel::Scalar`, which is the
//! engine's unchanged byte-at-a-time code; the golden vectors re-run every kernel against the independent reference
//! (`cp012_golden_vectors.rs`). A kernel this CPU lacks is reported NOT RUN by name, never skipped silently.
//!
//! Geometries: every k in 1..=20 with every m in 1..=8, the k + m = 255 edges; lengths 1..=300 around every vector
//! width, a block (32 KiB) +- 1, 4 MiB and 16 MiB (`MAX_FRAGMENT_LEN`); input and output slices at unaligned offsets
//! 1..63; random, all-zero and all-0xFF data; reconstruction of every erasure pattern up to m for k <= 8, m <= 4.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_cp_012_ec::simd::gfni_matrix;
use nv_stx_cp_012_ec::{
    EcError, Field, Kernel, MAX_FRAGMENT_LEN, ParityMatrix, Reconstruction, SoftwareEngine,
};

/// xorshift64*: deterministic test bytes (no randomness is needed, only variety).
struct Bytes(u64);

impl Bytes {
    fn fill(&mut self, b: &mut [u8]) {
        for x in b.iter_mut() {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            *x = (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
    }
}

#[allow(clippy::print_stderr)]
fn kernels() -> Vec<Kernel> {
    let mut run = Vec::new();
    for k in Kernel::ALL.into_iter().filter(|k| *k != Kernel::Scalar) {
        if k.available() {
            run.push(k);
        } else {
            eprintln!("NOT RUN: kernel {} (this CPU lacks it)", k.name());
        }
    }
    eprintln!(
        "RUN: kernels {:?}",
        run.iter().map(|k| k.name()).collect::<Vec<_>>()
    );
    run
}

fn cauchy(k: u8, m: u8) -> ParityMatrix {
    ParityMatrix::cauchy(Field::Gf256Poly11D, k, m).unwrap()
}

/// Encodes `data` on `kernel` into parity slices that start `out_off` bytes into their buffers.
fn encode(kernel: Kernel, mx: &ParityMatrix, data: &[&[u8]], out_off: usize) -> Vec<Vec<u8>> {
    let len = data[0].len();
    let mut bufs = vec![vec![0xA5u8; len + out_off]; usize::from(mx.m())];
    let mut out: Vec<&mut [u8]> = bufs.iter_mut().map(|b| &mut b[out_off..]).collect();
    SoftwareEngine
        .encode_into_with(kernel, mx, data, &mut out)
        .unwrap();
    bufs.into_iter().map(|b| b[out_off..].to_vec()).collect()
}

/// `k` data fragments of `len` bytes, each starting `off` bytes into its own buffer.
fn data(k: usize, len: usize, off: usize, seed: u64) -> Vec<Vec<u8>> {
    let mut g = Bytes(seed | 1);
    (0..k)
        .map(|_| {
            let mut b = vec![0u8; len + off];
            g.fill(&mut b);
            b
        })
        .collect()
}

fn check(
    kernels: &[Kernel],
    k: u8,
    m: u8,
    len: usize,
    in_off: usize,
    out_off: usize,
    fill: Option<u8>,
) {
    let mx = cauchy(k, m);
    let mut bufs = data(
        usize::from(k),
        len,
        in_off,
        u64::from(k) << 32 | u64::from(m) << 24 | len as u64,
    );
    if let Some(b) = fill {
        bufs.iter_mut().for_each(|d| d.fill(b));
    }
    let refs: Vec<&[u8]> = bufs.iter().map(|b| &b[in_off..]).collect();
    let want = encode(Kernel::Scalar, &mx, &refs, 0);
    for &kernel in kernels {
        assert_eq!(
            encode(kernel, &mx, &refs, out_off),
            want,
            "{} k {k} m {m} len {len} in+{in_off} out+{out_off} fill {fill:?}",
            kernel.name()
        );
    }
}

#[test]
fn every_kernel_encodes_every_small_geometry_like_scalar() {
    let ks = kernels();
    let mut lens: Vec<usize> = (1..=70).collect();
    lens.extend([95, 96, 97, 127, 128, 129, 191, 192, 193, 255, 256, 257, 300]);
    for k in 1..=20u8 {
        for m in 1..=8u8 {
            for &len in &lens {
                check(&ks, k, m, len, 0, 0, None);
            }
        }
    }
}

#[test]
fn every_kernel_encodes_unaligned_and_uniform_slices_like_scalar() {
    let ks = kernels();
    for off in [1, 7, 15, 31, 33, 63] {
        check(&ks, 4, 2, 4096 + 17, off, 64 - off, None);
        check(&ks, 10, 4, 1000, off, off, None);
    }
    for fill in [0x00, 0xFF] {
        check(&ks, 4, 2, 300, 0, 0, Some(fill));
        check(&ks, 20, 8, 300, 3, 5, Some(fill));
    }
}

#[test]
fn every_kernel_encodes_blocks_and_large_fragments_like_scalar() {
    let ks = kernels();
    for len in [(32 << 10) - 1, 32 << 10, (32 << 10) + 1, (64 << 10) + 63] {
        check(&ks, 4, 2, len, 0, 0, None);
        check(&ks, 17, 5, len, 1, 0, None); // two input groups (16 + 1), two output groups (4 + 1)
    }
    check(&ks, 4, 2, 4 << 20, 0, 0, None);
    check(&ks, 10, 4, (4 << 20) + 17, 0, 0, None);
    check(&ks, 20, 8, (1 << 20) + 33, 0, 0, None);
    check(&ks, 4, 2, MAX_FRAGMENT_LEN, 0, 0, None);
}

#[test]
fn every_kernel_encodes_the_255_fragment_edges_like_scalar() {
    let ks = kernels();
    for (k, m) in [(251u8, 4u8), (253, 2), (254, 1)] {
        check(&ks, k, m, 200, 0, 0, None);
    }
}

/// Every erasure pattern of up to m among k + m (at least one data fragment lost) rebuilds the original data on every
/// kernel, and the kernel's bytes equal the scalar kernel's.
#[test]
fn every_kernel_rebuilds_every_erasure_pattern_like_scalar() {
    let ks = kernels();
    for k in 1..=8u8 {
        for m in 1..=4u8 {
            let mx = cauchy(k, m);
            let len = 200;
            let bufs = data(usize::from(k), len, 0, u64::from(k) * 31 + u64::from(m));
            let refs: Vec<&[u8]> = bufs.iter().map(Vec::as_slice).collect();
            let parity = encode(Kernel::Scalar, &mx, &refs, 0);
            let all: Vec<&[u8]> = refs
                .iter()
                .copied()
                .chain(parity.iter().map(Vec::as_slice))
                .collect();
            let n = all.len();
            for mask in 1u32..(1 << n) {
                let lost = mask.count_ones() as usize;
                if lost > usize::from(m) || mask & ((1 << k) - 1) == 0 {
                    continue;
                }
                let slots: Vec<Option<&[u8]>> = (0..n)
                    .map(|i| (mask & (1 << i) == 0).then_some(all[i]))
                    .collect();
                for &kernel in std::iter::once(&Kernel::Scalar).chain(&ks) {
                    let mut out_b = vec![vec![0u8; len]; usize::from(k)];
                    let mut out: Vec<&mut [u8]> = out_b.iter_mut().map(Vec::as_mut_slice).collect();
                    let r = SoftwareEngine
                        .reconstruct_into_with(kernel, &mx, &slots, &mut out)
                        .unwrap();
                    assert_eq!(r, Reconstruction::Rebuilt);
                    assert_eq!(out_b, bufs, "{} k {k} m {m} lost {mask:#b}", kernel.name());
                }
            }
        }
    }
}

/// A kernel this CPU lacks is refused by name, never replaced by another; the scalar kernel always runs.
#[test]
fn a_missing_kernel_is_refused_and_scalar_always_runs() {
    let mx = cauchy(4, 2);
    let d = data(4, 64, 0, 9);
    let refs: Vec<&[u8]> = d.iter().map(Vec::as_slice).collect();
    assert!(Kernel::Scalar.available());
    for kernel in Kernel::ALL {
        let mut p = vec![vec![0u8; 64]; 2];
        let mut out: Vec<&mut [u8]> = p.iter_mut().map(Vec::as_mut_slice).collect();
        let got = SoftwareEngine.encode_into_with(kernel, &mx, &refs, &mut out);
        if kernel.available() {
            assert!(got.is_ok(), "{}", kernel.name());
        } else {
            assert_eq!(got.unwrap_err(), EcError::KernelUnavailable(kernel));
        }
    }
    // no `simd-active` (a `--no-default-features` build, the A/B's A arm): the engine's own entry points stay on the
    // scalar kernel
    if !cfg!(feature = "simd-active") {
        assert_eq!(Kernel::active(), Kernel::Scalar);
    }
    assert!(Kernel::best().available());
}

/// The default flip (23 November 2026, after the paired x86 + aarch64 A/B: simd-active faster at every cell on both
/// arches): `simd-active` is a default feature, read from the manifest so the pin holds in every build of this test,
/// and a build with it runs [`Kernel::best`], never scalar on a CPU with a SIMD kernel: NEON on aarch64, where it is
/// mandatory, and one of gfni512, gfni256 and avx2 on an x86_64 that has one.
#[test]
fn a_default_build_runs_the_best_simd_kernel_neon_on_aarch64() {
    let manifest =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    assert!(
        manifest
            .lines()
            .any(|l| l.trim() == r#"default = ["simd-active"]"#),
        "simd-active is no longer CP-012's default feature"
    );
    if !cfg!(feature = "simd-active") {
        return; // a `--no-default-features` build: the scalar half is pinned above
    }
    let active = Kernel::active();
    assert_eq!(active, Kernel::best());
    if cfg!(target_arch = "aarch64") {
        assert_eq!(active, Kernel::Neon);
    }
    if cfg!(target_arch = "x86_64") && Kernel::best() != Kernel::Scalar {
        assert!(
            matches!(active, Kernel::Gfni512 | Kernel::Gfni256 | Kernel::Avx2),
            "{}",
            active.name()
        );
    }
}

/// The GF2P8AFFINEQB bit matrices equal klauspost's independently generated `gf2p811dMulMatrices`
/// (reedsolomon v1.12.4 galois.go:943) for the same field 0x11D.
#[test]
fn the_gfni_matrices_match_an_independent_table() {
    for (c, want) in [
        (0u8, 0u64),
        (1, 0x0102_0408_1020_4080),
        (2, 0x8001_8284_8810_2040),
        (3, 0x8103_868c_9830_60c0),
        (4, 0x4080_41c2_c488_1020),
        (255, 0x5fbf_211d_65cb_972f),
    ] {
        assert_eq!(gfni_matrix(c), want, "c {c}");
    }
}
