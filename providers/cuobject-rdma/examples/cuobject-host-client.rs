//! Test tooling (SEAM-01 INV-WS-50; never packed; feature `client`): the client half of the R2 provider run, on the
//! fsp01 host (`host-attached-unqualified-client`). Registers a `--size`-byte region filled with 0xA5 behind a DCT
//! keyed with cuObject's default DC key, prints `descriptor <P-5 text>`, then waits for one line `verify <len> <seed>`
//! (on stdin, or in the file `--control FILE` once it exists; sent after the card's writer reported its result) and checks the first `len` bytes against the
//! pattern and the rest still 0xA5. Prints `verify ok` or `verify FAILED ...`; exit 0 only on ok.
//!
//! R3 (PUT by RDMA_READ): `--source-seed S --source-len N` fills the first N bytes with the pattern before the
//! descriptor is printed, so the card's reader has a known source; the same `verify N S` then proves its reads left the
//! region unchanged.
//!
//! `cuobject-host-client --device mlx5_0 --port 1 --gid-index 3 --size 16777216 [--control FILE]`
//!
//! A user-level tool (XO ruling (1), 7 November 2026): no sudo, run from a lane scratch directory, deleted after the
//! run. The descriptor it prints names only this process's own test region.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::io::BufRead;

use nv_stx_cuobject_rdma::{DEFAULT_DC_KEY, HostRegion};

/// Must equal the card writer's pattern (examples/cuobject-card-write.rs).
fn pattern(seed: u64, i: u64) -> u8 {
    let x = (i ^ seed.rotate_left(17)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (x >> 56) as u8
}

const FILL: u8 = 0xa5;
/// How long `--control FILE` waits for the file (the card step runs in between, under card-guard).
const CONTROL_WAIT: std::time::Duration = std::time::Duration::from_secs(1800);

/// Waits for `path` to exist (the driver renames it into place whole) and returns its first line.
fn wait_for(path: &str) -> Option<String> {
    let t0 = std::time::Instant::now();
    while t0.elapsed() < CONTROL_WAIT {
        if let Ok(text) = std::fs::read_to_string(path) {
            return text.lines().next().map(str::to_owned);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    None
}

fn arg<T: std::str::FromStr>(args: &[String], name: &str) -> Option<T> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse().ok())
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let (Some(device), Some(port), Some(gid_index), Some(size)) = (
        arg::<String>(&args, "--device"),
        arg::<u8>(&args, "--port"),
        arg::<u8>(&args, "--gid-index"),
        arg::<u32>(&args, "--size"),
    ) else {
        eprintln!("usage: cuobject-host-client --device D --port P --gid-index G --size N");
        return std::process::ExitCode::from(2);
    };
    let mut region = match HostRegion::open(&device, port, gid_index, size, DEFAULT_DC_KEY, FILL) {
        Ok(r) => r,
        Err(e) => {
            println!("error open {e}");
            return std::process::ExitCode::from(1);
        }
    };
    if let (Some(seed), Some(n)) = (
        arg::<u64>(&args, "--source-seed"),
        arg::<u64>(&args, "--source-len"),
    ) {
        region.fill(|i| if i < n { pattern(seed, i) } else { FILL });
        println!("source filled bytes={} seed={seed}", n.min(u64::from(size)));
    }
    println!("diag {}", region.diag());
    println!("descriptor {}", region.descriptor());
    let line = match arg::<String>(&args, "--control") {
        Some(path) => match wait_for(&path) {
            Some(l) => l,
            None => {
                println!("error no control file within {} s", CONTROL_WAIT.as_secs());
                return std::process::ExitCode::from(2);
            }
        },
        None => {
            let mut l = String::new();
            if std::io::stdin().lock().read_line(&mut l).is_err() {
                println!("error stdin");
                return std::process::ExitCode::from(2);
            }
            l
        }
    };
    let mut it = line.split_whitespace();
    let (Some("verify"), Some(len), Some(seed)) = (
        it.next(),
        it.next().and_then(|v| v.parse::<u64>().ok()),
        it.next().and_then(|v| v.parse::<u64>().ok()),
    ) else {
        println!("error expected: verify <len> <seed>");
        return std::process::ExitCode::from(2);
    };
    let bytes = region.snapshot();
    let len = usize::try_from(len).unwrap_or(usize::MAX).min(bytes.len());
    if let Some(i) = (0..len).find(|&i| bytes[i] != pattern(seed, i as u64)) {
        println!("verify FAILED pattern mismatch at {i}");
        return std::process::ExitCode::from(1);
    }
    if let Some(i) = (len..bytes.len()).find(|&i| bytes[i] != FILL) {
        println!("verify FAILED byte past the written range changed at {i}");
        return std::process::ExitCode::from(1);
    }
    println!("verify ok bytes={len} untouched={}", bytes.len() - len);
    std::process::ExitCode::SUCCESS
}
