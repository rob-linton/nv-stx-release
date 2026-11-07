//! Test tooling (SEAM-01 INV-WS-50; never packed; feature `client`): the client half of the R2 provider run, on the
//! fsp01 host (`host-attached-unqualified-client`). Registers a `--size`-byte region filled with 0xA5 behind a DCT
//! keyed with cuObject's default DC key, prints `descriptor <P-5 text>`, then waits for one stdin line
//! `verify <len> <seed>` (sent after the card's writer reported success) and checks the first `len` bytes against the
//! pattern and the rest still 0xA5. Prints `verify ok` or `verify FAILED ...`; exit 0 only on ok.
//!
//! `cuobject-host-client --device mlx5_0 --port 1 --gid-index 3 --size 16777216`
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
    let region = match HostRegion::open(&device, port, gid_index, size, DEFAULT_DC_KEY, FILL) {
        Ok(r) => r,
        Err(e) => {
            println!("error open {e}");
            return std::process::ExitCode::from(1);
        }
    };
    println!("descriptor {}", region.descriptor());
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() {
        println!("error stdin");
        return std::process::ExitCode::from(2);
    }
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
