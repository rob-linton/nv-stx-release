//! D36 per-request authentication cost (WP-D0-17 slice 1; SEAM-14 §3.8; MASTER_PLAN §9.11.18 bottleneck budget).
//!
//! A measurement, not a pass/fail test. Run it pinned to one core on an otherwise idle host and keep the printed host
//! line with the numbers:
//!
//! ```text
//! cargo build --release -p nv-stx-auth --example auth-cost
//! taskset -c 2 target/release/examples/auth-cost [iterations]
//! ```
//!
//! It times the three costs an S3 request can pay for authentication:
//! - `derive`: the cache-miss path (`RecordCredentialAuthority::derive` with an in-memory record lookup, the AES-256-GCM
//!   open of the dev-only sealed test credential, and the four-HMAC SigV4 key chain). nv-stx-lb's grant cache runs it
//!   once per (namespace, access key, date, region), never per request;
//! - `request_hit`: the per-request cost with a cached kSigning. That is SHA-256 of a typical canonical request, one
//!   HMAC-SHA256 over the string to sign, and a constant-time compare. CP-021 pays it on every request;
//! - `sha256_payload` and `chunk_sig`: the per-byte cost of a signed payload (`x-amz-content-sha256`) and the
//!   per-chunk signature of aws-chunked uploads (one HMAC per chunk);
//! - `parallel_chunks`: aggregate chunk-hash throughput over T threads (operator ruling 2 November 2026: large-object
//!   throughput ≥ 95 % of line rate). A plain signed payload is one SHA-256 chain over the whole body, so it is
//!   sequential and capped at one core's rate per object. With `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` each chunk's
//!   SHA-256 is independent, so chunks hash on parallel cores, and only the per-chunk HMAC chain (about 0.3 µs a
//!   chunk) is sequential. Run this section without a one-core `taskset` (for example `taskset -c 1-4`, or
//!   unpinned); the single-core rows above should be pinned.
//!
//! No KMS call exists on any of these paths (D36).
#![allow(clippy::print_stdout)] // a measurement tool reports on stdout (SEAM-01 §3.11)

use std::collections::HashMap;
use std::error::Error;
use std::hint::black_box;
use std::time::Instant;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use nv_stx_auth::AuthError;
use nv_stx_auth::s3cred::seal::{RingSecretOpener, seal_secret};
use nv_stx_auth::s3cred::{
    Clock, CredentialAuthority, CredentialKind, CredentialState, RecordCredentialAuthority,
    RecordLookup, S3CredentialRecord, date_start_ms,
};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, NamespaceId, NodeId, PrincipalId, TenantId};
use nv_stx_types::{NamespaceScope, ServiceInstanceRef, ServiceRole};
use zeroize::Zeroizing;

const AKID: &str = "NXABCDEFGHIJKLMNOPQR";
const DATE: [u8; 8] = *b"20261102";
const REGION: &str = "us-east-1";

fn raw_id(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b
}

struct Records(HashMap<(NamespaceScope, String), S3CredentialRecord>);
impl RecordLookup for Records {
    fn lookup(&self, scope: NamespaceScope, akid: &str) -> Option<S3CredentialRecord> {
        self.0.get(&(scope, akid.to_owned())).cloned()
    }
}

struct Fixed(u64);
impl Clock for Fixed {
    fn now_ms(&self) -> Option<u64> {
        Some(self.0)
    }
}

/// `prefix` followed by the lowercase hex of `hash`: the SigV4 string-to-sign shape.
fn string_to_sign(prefix: &str, hash: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(prefix.len() + 2 * hash.len());
    out.extend_from_slice(prefix.as_bytes());
    for b in hash {
        out.push(HEX[usize::from(b >> 4)]);
        out.push(HEX[usize::from(b & 0x0f)]);
    }
    out
}

/// p50, p99 and mean of per-operation samples, in nanoseconds.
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

fn time<F: FnMut() -> Result<(), Box<dyn Error>>>(
    n: usize,
    mut f: F,
) -> Result<Vec<u64>, Box<dyn Error>> {
    for _ in 0..n / 10 {
        f()?; // warm-up
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        f()?;
        out.push(u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX));
    }
    Ok(out)
}

fn report(name: &str, samples: Vec<u64>) {
    let (p50, p99, mean) = summary(samples);
    let per_core = if mean > 0.0 { 1e9 / mean } else { 0.0 };
    println!(
        "{name:<16} p50 {p50:>8} ns  p99 {p99:>8} ns  mean {mean:>10.1} ns  {per_core:>12.0} ops/s/core"
    );
}

fn host_line() -> String {
    let cpu = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("model name") || l.starts_with("CPU part"))
                .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_owned())
        })
        .unwrap_or_else(|| "unknown".into());
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0);
    format!(
        "host arch={} cpu=\"{cpu}\" available_parallelism={cores}",
        std::env::consts::ARCH
    )
}

fn main() -> Result<(), Box<dyn Error>> {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(20_000);
    println!("{}", host_line());
    println!("iterations={n} (pin with taskset; a noisy host is labelled, not hidden)");

    // dev-only sealed test credential (OD-AUZ-02 (a)); no production-custody claim
    let rng = SystemRandom::new();
    let scope = NamespaceScope {
        tenant: TenantId::from_bytes(raw_id(1))?,
        namespace: NamespaceId::from_bytes(raw_id(1))?,
    };
    let cred = CredentialId::from_bytes(raw_id(1))?;
    let ring_key = Zeroizing::new([0x5au8; 32]);
    let secret = [0x11u8; 30];
    let sealed = seal_secret(&ring_key, 1, scope, cred, &secret, &rng)?;
    let record = S3CredentialRecord {
        credential_id: cred,
        access_key_id: AKID.into(),
        scope,
        principal_id: PrincipalId::from_bytes(raw_id(2))?,
        kind: CredentialKind::Permanent,
        restriction: None,
        sealed_secret: sealed,
        state: CredentialState::Active,
        credential_generation: CredentialGeneration::new(1).ok_or("generation")?,
        created_at_ms: 0,
        expires_at_ms: None,
    };
    let mut records = HashMap::new();
    records.insert((scope, AKID.to_owned()), record);
    let auth = RecordCredentialAuthority::new(
        Records(records),
        RingSecretOpener::new([(1, ring_key)])?,
        Fixed(date_start_ms(DATE)? + 3_600_000),
    );
    let lb = ServiceInstanceRef {
        node: NodeId::from_bytes(raw_id(9))?,
        role: ServiceRole::Lb,
    };

    report(
        "derive",
        time(n, || {
            let k = auth
                .derive(scope, AKID.as_bytes(), DATE, REGION, &lb)
                .map_err(|e: AuthError| e.to_string())?;
            black_box(&k);
            Ok(())
        })?,
    );

    let k = auth
        .derive(scope, AKID.as_bytes(), DATE, REGION, &lb)
        .map_err(|e| e.to_string())?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &k.k_signing[..]);
    // a typical PUT canonical request (about 400 bytes) and its string to sign
    let canonical = format!(
        "PUT\n/bucket/{}\n\nhost:ns1.s3.example.internal\nx-amz-content-sha256:{}\nx-amz-date:20261102T010203Z\n\n\
         host;x-amz-content-sha256;x-amz-date\n{}",
        "k".repeat(64),
        "e".repeat(64),
        "e".repeat(64)
    );
    let prefix = format!("AWS4-HMAC-SHA256\n20261102T010203Z\n20261102/{REGION}/s3/aws4_request\n");
    let presented = {
        let h = digest(&SHA256, canonical.as_bytes());
        hmac::sign(&key, &string_to_sign(&prefix, h.as_ref()))
    };
    report(
        "request_hit",
        time(n, || {
            let h = digest(&SHA256, black_box(canonical.as_bytes()));
            let sig = hmac::sign(&key, &string_to_sign(&prefix, h.as_ref()));
            verify_slices_are_equal(sig.as_ref(), presented.as_ref())
                .map_err(|_| "signature mismatch")?;
            Ok(())
        })?,
    );

    // per-byte payload hashing and aws-chunked per-chunk signatures (the chunk string to sign carries the scope, the
    // previous signature and the empty-string hash, about 200 bytes before the chunk hash)
    let chunk_prefix = format!(
        "AWS4-HMAC-SHA256-PAYLOAD\n20261102T010203Z\n20261102/{REGION}/s3/aws4_request\n{}\n{}\n",
        "4".repeat(64),
        "e".repeat(64)
    );
    for size in [64 * 1024usize, 1024 * 1024] {
        let buf = vec![0xa5u8; size];
        let reps = (n / 20).max(50);
        let samples = time(reps, || {
            black_box(digest(&SHA256, black_box(&buf)));
            Ok(())
        })?;
        // GB/s from the p50: robust to a loaded host; the mean is printed beside it so the noise stays visible
        let (p50, _, mean) = summary(samples);
        let gbs = if p50 > 0 {
            size as f64 / p50 as f64
        } else {
            0.0
        };
        println!(
            "sha256_payload   size {size:>8} B  p50 {p50:>9} ns  mean {mean:>11.0} ns  {gbs:>6.2} GB/s/core (p50)"
        );
        let chunk_samples = time(reps, || {
            let h = digest(&SHA256, black_box(&buf));
            let sts = string_to_sign(&chunk_prefix, h.as_ref());
            black_box(hmac::sign(&key, &sts));
            Ok(())
        })?;
        let (c50, _, _) = summary(chunk_samples);
        let cgbs = if c50 > 0 {
            size as f64 / c50 as f64
        } else {
            0.0
        };
        println!(
            "chunk_sig        size {size:>8} B  p50 {c50:>9} ns  {cgbs:>6.2} GB/s/core (hash + per-chunk HMAC)"
        );
    }
    parallel_chunks(&key, &chunk_prefix)
}

/// Aggregate aws-chunked hashing over T threads: each thread hashes its share of 1 MiB chunks (SHA-256 of the chunk,
/// independent per chunk); the per-chunk HMAC chain then runs once, sequentially, over all chunk hashes, as a
/// verifier must do in order. Reports wall-clock GB/s for the whole object.
fn parallel_chunks(key: &hmac::Key, chunk_prefix: &str) -> Result<(), Box<dyn Error>> {
    const CHUNK: usize = 1024 * 1024;
    const CHUNKS: usize = 256; // a 256 MiB object
    let body = vec![0x3cu8; CHUNK];
    let max = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let mut threads = vec![1usize, 2, 4, 8];
    threads.retain(|&t| t <= max);
    if !threads.contains(&max) {
        threads.push(max);
    }
    for t in threads {
        let start = Instant::now();
        let mut hashes: Vec<[u8; 32]> = vec![[0u8; 32]; CHUNKS];
        std::thread::scope(|s| {
            for slice in hashes.chunks_mut(CHUNKS.div_ceil(t)) {
                let body = &body;
                s.spawn(move || {
                    for h in slice.iter_mut() {
                        h.copy_from_slice(digest(&SHA256, black_box(body)).as_ref());
                    }
                });
            }
        });
        // the sequential part: one HMAC per chunk, in order (previous-signature chaining)
        let mut prev = hmac::sign(key, b"seed");
        for h in &hashes {
            let mut sts = string_to_sign(chunk_prefix, h);
            sts.extend_from_slice(prev.as_ref());
            prev = hmac::sign(key, &sts);
        }
        black_box(&prev);
        let secs = start.elapsed().as_secs_f64();
        let gbs = if secs > 0.0 {
            (CHUNK * CHUNKS) as f64 / secs / 1e9
        } else {
            0.0
        };
        println!(
            "parallel_chunks  threads {t:>2}  object {:>4} MiB  {gbs:>6.2} GB/s (wall clock)",
            CHUNKS
        );
    }
    Ok(())
}
