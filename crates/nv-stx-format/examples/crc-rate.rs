//! Per-core CRC32C rate (D36 WP-D0-15; SEAM-04 OD-PF-02): `crc32c` (crc-fast, hardware path) against the byte-table
//! reference `crc32c_table`, on one thread over a 1 MiB buffer.
//!
//! `cargo run --release -p nv-stx-format --example crc-rate [-- <MiB to hash per implementation>]`
//!
//! Harness health: both implementations must give the RFC 3720 check value, and must agree on the 1 MiB buffer,
//! before anything is timed (a wrong CRC is never reported as a rate). A run that hashed less than 1 GiB with the fast
//! path is NO DATA (too short to time). Development-host figure: it says nothing about the T0 beds or the card.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use nv_stx_format::crc32c::{crc32c, crc32c_table};

const MIB: usize = 1 << 20;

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

fn rate(f: impl Fn(&[u8]) -> u32, buf: &[u8], mib: usize) -> (f64, u32) {
    let mut acc = 0u32;
    for _ in 0..4 {
        acc ^= f(black_box(buf)); // warm-up
    }
    let t = Instant::now();
    for _ in 0..mib {
        acc ^= f(black_box(buf));
    }
    let s = t.elapsed().as_secs_f64();
    (mib as f64 * MIB as f64 / s / 1e9, acc)
}

fn main() -> ExitCode {
    let fast_mib: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(4096);
    let buf: Vec<u8> = (0..MIB)
        .map(|i| (i.wrapping_mul(131) % 251) as u8)
        .collect();

    // harness health: known answer and agreement before any timing
    let ok = crc32c(b"123456789") == 0xE306_9283
        && crc32c_table(0, b"123456789") == 0xE306_9283
        && crc32c(&buf) == crc32c_table(0, &buf);
    if !ok {
        eprintln!("crc-rate: NO DATA: the known-answer or agreement check failed; nothing timed");
        return ExitCode::from(2);
    }
    if fast_mib < 1024 {
        eprintln!("crc-rate: NO DATA: {fast_mib} MiB is below the 1 GiB minimum for a timed run");
        return ExitCode::from(2);
    }
    let (fast, a) = rate(crc32c, &buf, fast_mib);
    // the table is ~100x slower: time it on 1/64 of the bytes (at least 16 MiB)
    let table_mib = (fast_mib / 64).max(16);
    let (table, b) = rate(|d| crc32c_table(0, d), &buf, table_mib);
    println!("cpu: {}", cpu_model());
    println!("arch: {}", std::env::consts::ARCH);
    println!("crc32c (crc-fast) : {fast:.2} GB/s per core over {fast_mib} MiB");
    println!("crc32c_table      : {table:.2} GB/s per core over {table_mib} MiB");
    println!("speedup           : {:.0}x", fast / table);
    // `a`/`b` only keep the timed loops observable; the agreement checked before timing is what proves correctness
    black_box((a, b));
    println!("crc of the buffer : {:08x}", crc32c(&buf));
    ExitCode::SUCCESS
}
