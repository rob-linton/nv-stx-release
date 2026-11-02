//! D36 per-request SigV4 verification cost (WP-D0-16 sub-slice S1a; MASTER_PLAN §9.11.18). A measurement, not a
//! pass/fail test. Run pinned to one core on an idle host and keep the printed host line with the numbers:
//!
//! ```text
//! cargo build --release -p nv-stx-cp-021-s3 --example sigv4-cost
//! taskset -c 2 target/release/examples/sigv4-cost [iterations]
//! ```
//!
//! - `parse+verify`: `parse_authorization` + `verify_header` on the published AWS S3 chunked-upload request with a
//!   cached kSigning (the per-request cost with a grant-cache hit; the body is not touched);
//! - `chunk_step`: one `ChunkChain::step` (the per-chunk cost of aws-chunked on top of the chunk's SHA-256, which the
//!   `IngestHasher` already computes).
#![allow(
    clippy::print_stdout,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)] // a measurement tool

use std::error::Error;
use std::hint::black_box;
use std::time::Instant;

use aws_lc_rs::hmac;
use nv_stx_cp_021_s3::sigv4::{
    ChunkChain, Expect, RawRequestHead, Scratch, parse_authorization, verify_header,
};
use nv_stx_locks::time::{QualifiedNow, TimeEvidenceId, UnixMillis};
use nv_stx_types::generation::TimePolicyGeneration;
use nv_stx_types::id::NodeId;

fn k_signing() -> [u8; 32] {
    let step = |k: &[u8], m: &[u8]| {
        hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, k), m)
            .as_ref()
            .to_vec()
    };
    let mut k = step(b"AWS4wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", b"20130524");
    for m in [&b"us-east-1"[..], b"s3", b"aws4_request"] {
        k = step(&k, m);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&k);
    out
}

fn summary(mut ns: Vec<u64>) -> (u64, u64, f64) {
    ns.sort_unstable();
    let pick = |q: usize| {
        ns.get(ns.len().saturating_sub(1) * q / 100)
            .copied()
            .unwrap_or(0)
    };
    let mean = ns.iter().map(|&v| v as f64).sum::<f64>() / ns.len().max(1) as f64;
    (pick(50), pick(99), mean)
}

fn report(name: &str, samples: Vec<u64>) {
    let (p50, p99, mean) = summary(samples);
    let per_core = if mean > 0.0 { 1e9 / mean } else { 0.0 };
    println!(
        "{name:<16} p50 {p50:>8} ns  p99 {p99:>8} ns  mean {mean:>10.1} ns  {per_core:>12.0} ops/s/core"
    );
}

fn time<F: FnMut() -> Result<(), Box<dyn Error>>>(
    n: usize,
    mut f: F,
) -> Result<Vec<u64>, Box<dyn Error>> {
    for _ in 0..n / 10 {
        f()?;
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        f()?;
        out.push(u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX));
    }
    Ok(out)
}

fn main() -> Result<(), Box<dyn Error>> {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(50_000);
    let cpu = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("model name") || l.starts_with("CPU part"))
                .map(str::to_owned)
        })
        .and_then(|l| l.split(':').nth(1).map(|v| v.trim().to_owned()))
        .unwrap_or_else(|| "unknown".into());
    let cores = std::thread::available_parallelism()
        .map(|c| c.get())
        .unwrap_or(0);
    println!(
        "host arch={} cpu=\"{cpu}\" available_parallelism={cores}",
        std::env::consts::ARCH
    );
    println!("iterations={n} (pin with taskset; a noisy host is labelled, not hidden)");

    let headers: [(&[u8], &[u8]); 8] = [
        (b"Host", b"s3.amazonaws.com"),
        (b"x-amz-date", b"20130524T000000Z"),
        (b"x-amz-storage-class", b"REDUCED_REDUNDANCY"),
        (
            b"Authorization",
            b"AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=\
content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;\
x-amz-storage-class,Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9",
        ),
        (b"x-amz-content-sha256", b"STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
        (b"Content-Encoding", b"aws-chunked"),
        (b"x-amz-decoded-content-length", b"66560"),
        (b"Content-Length", b"66824"),
    ];
    let head = RawRequestHead {
        method: b"PUT",
        raw_path: b"/examplebucket/chunkObject.txt",
        raw_query: b"",
        headers: &headers,
    };
    let t = 1_369_353_600_000;
    let mut node = [0u8; 16];
    node[15] = 1;
    let now = QualifiedNow::new(
        UnixMillis::from_millis(t),
        UnixMillis::from_millis(t),
        TimePolicyGeneration::new(1).ok_or("generation")?,
        TimeEvidenceId::new(1).ok_or("evidence")?,
        NodeId::from_bytes(node)?,
    )
    .map_err(|_| "interval")?;
    let expect = Expect {
        region: b"us-east-1",
        now: &now,
    };
    let k = k_signing();
    let mut scratch = Scratch::default();

    report(
        "parse+verify",
        time(n, || {
            let auth = parse_authorization(black_box(&head)).map_err(|e| e.to_string())?;
            black_box(
                verify_header(&head, &auth, &k, &expect, &mut scratch)
                    .map_err(|e| e.to_string())?,
            );
            Ok(())
        })?,
    );

    let auth = parse_authorization(&head).map_err(|e| e.to_string())?;
    let verified =
        verify_header(&head, &auth, &k, &expect, &mut scratch).map_err(|e| e.to_string())?;
    let first = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &[b'a'; 65_536]);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(first.as_ref());
    let sig = b"ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648";
    report(
        "chunk_step",
        time(n, || {
            let mut chain = ChunkChain::new(&k, &verified, &auth);
            chain
                .step(65_536, black_box(&hash), sig)
                .map_err(|e| e.to_string())?;
            Ok(())
        })?,
    );
    println!(
        "(chunk_step includes ChunkChain::new; per-chunk steady state is one HMAC over ~200 bytes)"
    );
    Ok(())
}
