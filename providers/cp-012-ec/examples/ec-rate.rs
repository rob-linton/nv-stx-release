//! Per-core cp-012 encode rate per kernel (the XO's GO of 17 November 2026: the measured rate that replaces the
//! design's hypotheses): 4+2 Cauchy over GF(2^8)/0x11D at 4 MiB data fragments (the S4.12 record size), on 1 thread
//! and on N threads (each thread its own buffers), for every kernel this CPU runs.
//!
//! `cargo run --release -p nv-stx-cp-012-ec --example ec-rate [-- <GiB of data per kernel per thread> [threads]]`
//!
//! Harness health: before anything is timed, every kernel's parity must equal the scalar kernel's on the timing
//! 4 MiB buffers and on an 8-byte stripe (the tail path); the scalar kernel itself is held to the independent golden
//! vectors by `tests/cp012_golden_vectors.rs`. A kernel that disagrees is NO DATA, never a rate. A run of less than
//! 1 GiB of data per kernel per thread is NO DATA. The figure is DATA bytes per second (parity not counted), for the
//! host it ran on only.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use nv_stx_cp_012_ec::{Field, Kernel, ParityMatrix, SoftwareEngine};

const FRAG: usize = 4 << 20;
const K: u8 = 4;
const M: u8 = 2;

fn cpu_model() -> String {
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("model name") || l.starts_with("CPU part"))
                .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string())
        })
        .unwrap_or_else(|| "unknown".into())
}

fn cpu_flags() -> String {
    let want = [
        "avx2", "avx512f", "avx512bw", "gfni", "asimd", "sve", "sve2",
    ];
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("flags") || l.starts_with("Features"))
                .map(|l| {
                    let have: Vec<&str> = l
                        .split(':')
                        .nth(1)
                        .unwrap_or("")
                        .split_whitespace()
                        .collect();
                    want.iter()
                        .filter(|w| have.contains(w))
                        .copied()
                        .collect::<Vec<_>>()
                        .join(" ")
                })
        })
        .unwrap_or_else(|| "unknown".into())
}

fn buffers(seed: u64) -> Vec<Vec<u8>> {
    let mut x = seed | 1;
    (0..K)
        .map(|_| {
            (0..FRAG)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    (x >> 24) as u8
                })
                .collect()
        })
        .collect()
}

fn encode(kernel: Kernel, mx: &ParityMatrix, data: &[Vec<u8>], parity: &mut [Vec<u8>]) -> bool {
    let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let mut out: Vec<&mut [u8]> = parity.iter_mut().map(Vec::as_mut_slice).collect();
    SoftwareEngine
        .encode_into_with(kernel, mx, &refs, &mut out)
        .is_ok()
}

/// Data GB/s on one thread over `rounds` stripes of 4 x 4 MiB.
fn timed(kernel: Kernel, mx: &ParityMatrix, seed: u64, rounds: usize) -> f64 {
    let data = buffers(seed);
    let mut parity = vec![vec![0u8; FRAG]; usize::from(M)];
    for _ in 0..2 {
        black_box(encode(kernel, mx, &data, &mut parity)); // warm-up
    }
    let t = Instant::now();
    for _ in 0..rounds {
        black_box(encode(kernel, mx, black_box(&data), &mut parity));
    }
    let s = t.elapsed().as_secs_f64();
    (rounds * FRAG * usize::from(K)) as f64 / s / 1e9
}

fn main() -> ExitCode {
    let gib: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(4);
    let threads: usize = std::env::args()
        .nth(2)
        .and_then(|a| a.parse().ok())
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map_or(1, |n| n.get())
                .min(16)
        });
    let Ok(mx) = ParityMatrix::cauchy(Field::Gf256Poly11D, K, M) else {
        eprintln!("ec-rate: NO DATA: the 4+2 Cauchy matrix did not build");
        return ExitCode::from(2);
    };
    if gib < 1 {
        eprintln!("ec-rate: NO DATA: {gib} GiB per kernel per thread is below the 1 GiB minimum");
        return ExitCode::from(2);
    }
    // a short stripe: the scalar tail path every kernel falls back to below one vector
    let short: Vec<Vec<u8>> = (0..K)
        .map(|j| (0..8).map(|i| (j * 8 + i).wrapping_mul(37)).collect())
        .collect();
    let mut gp_scalar = vec![vec![0u8; 8]; usize::from(M)];
    if !encode(Kernel::Scalar, &mx, &short, &mut gp_scalar) {
        eprintln!("ec-rate: NO DATA: the scalar kernel refused the short stripe");
        return ExitCode::from(2);
    }
    // agreement with scalar on the timing buffers, before anything is timed
    let data = buffers(7);
    let mut want = vec![vec![0u8; FRAG]; usize::from(M)];
    if !encode(Kernel::Scalar, &mx, &data, &mut want) {
        eprintln!("ec-rate: NO DATA: the scalar kernel refused the timing stripe");
        return ExitCode::from(2);
    }
    let rounds = (gib << 30).div_ceil(FRAG * usize::from(K));
    println!("cpu: {}", cpu_model());
    println!("arch: {}", std::env::consts::ARCH);
    println!("cpu flags (of interest): {}", cpu_flags());
    // a shared host's other load skews the figures: record it with them
    let load = || std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    println!("loadavg at start: {}", load().trim());
    println!(
        "geometry: {K}+{M}, {} MiB fragments; {gib} GiB data per kernel per thread; threads {threads}",
        FRAG >> 20
    );
    let mut failed = false;
    for kernel in Kernel::ALL {
        if !kernel.available() {
            println!("{:8}: NOT RUN (this CPU lacks it)", kernel.name());
            continue;
        }
        let mut got = vec![vec![0u8; FRAG]; usize::from(M)];
        let mut gp = vec![vec![0u8; 8]; usize::from(M)];
        if !encode(kernel, &mx, &data, &mut got)
            || got != want
            || !encode(kernel, &mx, &short, &mut gp)
            || gp != gp_scalar
        {
            println!(
                "{:8}: NO DATA (parity differs from the scalar kernel's)",
                kernel.name()
            );
            failed = true;
            continue;
        }
        // the scalar kernel is ~10x slower: time it on 1/8 of the data (still at least 1 GiB)
        let r = if kernel == Kernel::Scalar {
            rounds.div_ceil(8).max((1 << 30) / (FRAG * usize::from(K)))
        } else {
            rounds
        };
        let one = timed(kernel, &mx, 11, r);
        let all: Vec<f64> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..threads)
                .map(|t| {
                    let mx = &mx;
                    s.spawn(move || timed(kernel, mx, 13 + t as u64, r))
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap_or(0.0)).collect()
        });
        let sum: f64 = all.iter().sum();
        println!(
            "{:8}: {one:6.2} GB/s data on 1 thread; {sum:6.2} GB/s on {threads} threads ({:.2} per thread); {} GiB per thread",
            kernel.name(),
            sum / threads as f64,
            (r * FRAG * usize::from(K)) >> 30
        );
    }
    println!("loadavg at end: {}", load().trim());
    if failed {
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}
