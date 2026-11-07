//! Test tooling (SEAM-01 INV-WS-50; never packed): the server half of the R3 provider run on the card (PUT by
//! RDMA_READ). Reads the client's P-5 descriptor from the first stdin line, then reads `--len` bytes out of the client's
//! region through [`CuObjectRdma`] as a [`DirectClientReader`], in `--window`-byte reads at running offsets (what the
//! lb's `pull_direct` does with a cuObject PUT body), each awaited before the next, and checks every byte against the
//! deterministic pattern the host client filled the region with (`--source-seed`; an oracle independent of the
//! transfer).
//!
//! `cuobject-card-read --device mlx5_2 --port 1 --gid-index 1 --len 16777216 --window 1048576 --seed 7 < desc`
//!
//! Prints one `read ok` line (bytes, reads, elapsed), one `read FAILED` line or one `error` line; exit 0 only when every
//! read completed with the pattern. Development evidence only: the elapsed time is not a throughput claim (R4 measures,
//! with MinIO beside it, D37).
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::time::Instant;

mod common;
use common::{StderrLog, arg, block_on, pattern};

use nv_stx_cuobject_rdma::{Config, CuObjectRdma, Descriptor, DirectClientReader};

fn main() -> std::process::ExitCode {
    // the provider's diagnostics (status, vendor_err, errno) on stderr, INFO and above
    if tracing::subscriber::set_global_default(StderrLog).is_err() {
        eprintln!("cuobject-card-read: no stderr log (a subscriber is already set)");
    }
    let args: Vec<String> = std::env::args().collect();
    let (Some(device), Some(port), Some(gid_index), Some(len), Some(window), Some(seed)) = (
        arg::<String>(&args, "--device"),
        arg::<u8>(&args, "--port"),
        arg::<u8>(&args, "--gid-index"),
        arg::<u64>(&args, "--len"),
        arg::<u32>(&args, "--window"),
        arg::<u64>(&args, "--seed"),
    ) else {
        eprintln!(
            "usage: cuobject-card-read --device D --port P --gid-index G --len N --window W --seed S < descriptor"
        );
        return std::process::ExitCode::from(2);
    };
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        println!("error stdin");
        return std::process::ExitCode::from(2);
    }
    let Ok(d) = Descriptor::parse(line.trim_end().as_bytes()) else {
        println!("error descriptor refused");
        return std::process::ExitCode::from(1);
    };
    let p = match CuObjectRdma::open(Config::new(device, port, gid_index)) {
        Ok(p) => p,
        Err(e) => {
            println!("error open {e}");
            return std::process::ExitCode::from(1);
        }
    };
    let window = window.max(1);
    let t0 = Instant::now();
    let (mut off, mut reads) = (0u64, 0u64);
    while off < len {
        let n = u32::try_from((len - off).min(u64::from(window))).unwrap_or(window);
        let bytes = match block_on(p.read(&d, off, n)) {
            Ok(b) => b,
            Err(e) => {
                println!("error read at {off}: {e:?}");
                return std::process::ExitCode::from(1);
            }
        };
        if bytes.len() != n as usize {
            println!("read FAILED short read at {off}: {} of {n}", bytes.len());
            return std::process::ExitCode::from(1);
        }
        if let Some(i) = (0..bytes.len()).find(|&i| bytes[i] != pattern(seed, off + i as u64)) {
            println!("read FAILED pattern mismatch at {}", off + i as u64);
            return std::process::ExitCode::from(1);
        }
        off += u64::from(n);
        reads += 1;
    }
    println!(
        "read ok bytes={off} reads={reads} window={window} elapsed_us={}",
        t0.elapsed().as_micros()
    );
    std::process::ExitCode::SUCCESS
}
