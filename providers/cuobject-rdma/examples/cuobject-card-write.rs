//! Test tooling (SEAM-01 INV-WS-50; never packed): the server half of the R2 provider run on the card. Reads the
//! client's P-5 descriptor from the first stdin line, then writes `--len` bytes of the deterministic pattern into the
//! client's region through [`CuObjectRdma`], in `--window`-byte writes at running offsets (what the lb's `DirectSink`
//! does with a GET body), each awaited before the next.
//!
//! `cuobject-card-write --device mlx5_2 --port 1 --gid-index 1 --len 16777216 --window 1048576 --seed 7 < desc`
//!
//! Prints one `written` line (bytes, writes, elapsed) or one `error` line; exit 0 only when every write completed.
//! Development evidence only: the elapsed time is not a throughput claim (R4 measures, with MinIO beside it, D37).
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::time::Instant;

mod common;
use common::{StderrLog, arg, block_on, pattern};

use nv_stx_cuobject_rdma::{Config, CuObjectRdma, Descriptor, DirectClientWriter};

fn main() -> std::process::ExitCode {
    // the provider's diagnostics (status, vendor_err, errno) on stderr, INFO and above
    if tracing::subscriber::set_global_default(StderrLog).is_err() {
        eprintln!("cuobject-card-write: no stderr log (a subscriber is already set)");
    }
    let args: Vec<String> = std::env::args().collect();
    let (Some(device), Some(port), Some(gid_index), Some(len), Some(window), Some(seed)) = (
        arg::<String>(&args, "--device"),
        arg::<u8>(&args, "--port"),
        arg::<u8>(&args, "--gid-index"),
        arg::<u64>(&args, "--len"),
        arg::<usize>(&args, "--window"),
        arg::<u64>(&args, "--seed"),
    ) else {
        eprintln!(
            "usage: cuobject-card-write --device D --port P --gid-index G --len N --window W --seed S < descriptor"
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
    let t0 = Instant::now();
    let (mut off, mut writes) = (0u64, 0u64);
    while off < len {
        let n = window
            .min(usize::try_from(len - off).unwrap_or(window))
            .max(1);
        let bytes: Vec<u8> = (off..off + n as u64).map(|i| pattern(seed, i)).collect();
        if let Err(e) = block_on(p.write(&d, off, bytes)) {
            println!("error write at {off}: {e:?}");
            return std::process::ExitCode::from(1);
        }
        off += n as u64;
        writes += 1;
    }
    println!(
        "written bytes={off} writes={writes} window={window} elapsed_us={}",
        t0.elapsed().as_micros()
    );
    std::process::ExitCode::SUCCESS
}
