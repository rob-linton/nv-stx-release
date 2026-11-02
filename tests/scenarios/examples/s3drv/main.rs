//! The DEV-0 S3 test driver (WP-D0-03 task 4; `PLANS/implementation/DEV-0-REAL-FOUNDATION.md` §WP-D0-03).
//!
//! OQ-D0-11 working default (XO ruling, 3 November 2026): the AWS SDK for Rust is the client, an independent oracle
//! that shares no code with CP-021 or the D36 signer, and endpoint aliases resolve through a per-process map
//! ([`resolver::Resolver`]), so the target host's `/etc/hosts` and DNS are never touched. A name missing from the map is
//! an error, never a system-DNS fallback.
//!
//! - TLS: hyper 1 + rustls on aws-lc-rs, trusting only the given CA PEM (native roots off, SEAM-01 INV-WS-53). The
//!   endpoint host is the alias, so SNI and `Host` carry it.
//! - Credentials: a 0600 file `access_key_id\nsecret_access_key\n`, refused if the group or others have any access.
//!   The SDK config is built by hand: no `aws-config`, no environment, profile or IMDS chain.
//! - Results: every operation returns [`guard::OpResult`]; [`guard::guard_line`] gives the runner's
//!   `nvstx-guard <id> <CODE>` / `nvstx-accepted <id>` line. `nvstx_code` comes only from `x-nv-stx-error-code` or the
//!   XML `<NvStxDetail>` (SEAM-07 §3.22), never from the S3 code.
//! - Test tier only: the SDK crates are dev-dependencies of `nv-stx-scenarios` and this is an example target, so the
//!   SDK can reach no library, binary or release graph (SEAM-01 INV-WS-59, `cargo xtask check-deps`).
//!
//! The unit tests (resolver DENY, TLS SNI PRESERVE, wrong-name and wrong-CA DENY, guard lines through the real client
//! against an in-test responder) run under `cargo test -p nv-stx-scenarios --example s3drv`.
//!
//! Manual loopback rehearsal of the whole operation set (PUT, HEAD, GET with SHA-256, ListObjectsV2, COPY, multipart
//! create/upload/complete, DELETE) against the pinned MinIO (D37: RELEASE.2025-10-15T17-29-55Z) serving TLS for the
//! alias on 127.0.0.1. It is a rehearsal record, never bed evidence:
//!
//! ```text
//! cargo run -p nv-stx-scenarios --example s3drv -- --endpoint https://s3.dev.nvstx:9443 --address 127.0.0.1 \
//!     --region us-east-1 --credentials <0600 file> --ca <ca.pem> --bucket s3drv-reh --create-bucket \
//!     [--virtual-host]
//! ```
//!
//! Exit 0: every step returned its expected status and every GET hash matched; 1: a step did not (a product or
//! configuration finding); 2: the driver could not run a step (no response: NO DATA, never a failure of the server).
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a test-tooling binary (SEAM-01 §3.11)

mod driver;
mod guard;
mod resolver;
#[cfg(test)]
mod tests;

use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use driver::{Addressing, Driver, DriverError, sha256_hex};
use guard::{OpResult, guard_line};
use resolver::Resolver;

#[derive(Debug, Default)]
struct Args {
    endpoint: String,
    address: Option<IpAddr>,
    region: String,
    credentials: PathBuf,
    ca: PathBuf,
    bucket: String,
    create_bucket: bool,
    virtual_host: bool,
}

fn parse(mut it: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut a = Args {
        region: "us-east-1".to_owned(),
        ..Args::default()
    };
    while let Some(flag) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--endpoint" => a.endpoint = val()?,
            "--address" => {
                a.address = Some(val()?.parse().map_err(|e| format!("--address: {e}"))?);
            }
            "--region" => a.region = val()?,
            "--credentials" => a.credentials = PathBuf::from(val()?),
            "--ca" => a.ca = PathBuf::from(val()?),
            "--bucket" => a.bucket = val()?,
            "--create-bucket" => a.create_bucket = true,
            "--virtual-host" => a.virtual_host = true,
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    if a.endpoint.is_empty() || a.address.is_none() || a.bucket.is_empty() {
        return Err("--endpoint, --address and --bucket are required".to_owned());
    }
    Ok(a)
}

/// Deterministic test bytes (xorshift64*), so a hash mismatch is reproducible.
fn bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8
        })
        .collect()
}

struct Rehearsal {
    passed: u32,
    failed: u32,
}

impl Rehearsal {
    fn step(&mut self, id: &str, r: &OpResult, ok: bool) {
        println!(
            "s3drv {id}: status={} s3_code={} nvstx_code={} request_id={} sha256={} -> {}",
            r.status,
            r.s3_code.as_deref().unwrap_or("-"),
            r.nvstx_code.as_deref().unwrap_or("-"),
            r.request_id.as_deref().unwrap_or("-"),
            r.sha256.as_deref().unwrap_or("-"),
            if ok { "ok" } else { "UNEXPECTED" }
        );
        if let Some(line) = guard_line(id, r) {
            println!("{line}");
        }
        if ok {
            self.passed += 1;
        } else {
            self.failed += 1;
        }
    }
}

async fn rehearse(d: &Driver, b: &str, create: bool) -> Result<Rehearsal, DriverError> {
    let mut t = Rehearsal {
        passed: 0,
        failed: 0,
    };
    if create {
        let r = d.create_bucket(b).await?;
        let ok = r.is_success() || r.s3_code.as_deref() == Some("BucketAlreadyOwnedByYou");
        t.step("create-bucket", &r, ok);
    }
    let small = bytes(1 << 20, 1);
    let r = d.put(b, "s3drv/k1", small.clone()).await?;
    t.step("put", &r, r.is_success());
    let r = d.head(b, "s3drv/k1").await?;
    t.step("head", &r, r.status == 200);
    let r = d.get(b, "s3drv/k1").await?;
    t.step(
        "get",
        &r,
        r.status == 200 && r.sha256 == Some(sha256_hex(&small)),
    );
    let (r, keys) = d.list(b, "s3drv/").await?;
    let listed = keys.iter().any(|k| k == "s3drv/k1");
    t.step("list", &r, r.status == 200 && listed);
    let r = d.copy(b, "s3drv/k1", b, "s3drv/k2").await?;
    t.step("copy", &r, r.is_success());
    let r = d.get(b, "s3drv/k2").await?;
    t.step(
        "get-copy",
        &r,
        r.status == 200 && r.sha256 == Some(sha256_hex(&small)),
    );
    let (r, upload) = d.create_multipart(b, "s3drv/k3").await?;
    t.step("mpu-create", &r, r.is_success() && upload.is_some());
    let upload = upload.unwrap_or_default();
    // S3's minimum size for every part but the last is 5 MiB
    let p1 = bytes(5 << 20, 2);
    let p2 = bytes(4096 + 7, 3);
    let mut parts = Vec::new();
    for (n, p) in [(1, p1.clone()), (2, p2.clone())] {
        let (r, etag) = d.upload_part(b, "s3drv/k3", &upload, n, p).await?;
        t.step(
            &format!("mpu-part{n}"),
            &r,
            r.is_success() && etag.is_some(),
        );
        parts.push((n, etag.unwrap_or_default()));
    }
    let r = d.complete_multipart(b, "s3drv/k3", &upload, &parts).await?;
    t.step("mpu-complete", &r, r.is_success());
    let whole: Vec<u8> = p1.iter().chain(p2.iter()).copied().collect();
    let r = d.get(b, "s3drv/k3").await?;
    t.step(
        "get-mpu",
        &r,
        r.status == 200 && r.sha256 == Some(sha256_hex(&whole)),
    );
    for k in ["s3drv/k1", "s3drv/k2", "s3drv/k3"] {
        let r = d.delete(b, k).await?;
        t.step("delete", &r, r.is_success());
    }
    let r = d.head(b, "s3drv/k1").await?;
    t.step("head-deleted", &r, r.status == 404);
    Ok(t)
}

fn main() -> ExitCode {
    let a = match parse(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("s3drv: {e}");
            return ExitCode::from(2);
        }
    };
    let run = || -> Result<Rehearsal, DriverError> {
        let alias = driver::endpoint_alias(&a.endpoint)?;
        let ip = a
            .address
            .ok_or_else(|| DriverError::Config("no --address".to_owned()))?;
        let mut names = vec![(alias.clone(), ip)];
        let addressing = if a.virtual_host {
            names.push((format!("{}.{alias}", a.bucket), ip));
            Addressing::VirtualHost
        } else {
            Addressing::Path
        };
        let resolver = Resolver::new(names).map_err(DriverError::Config)?;
        let ca = std::fs::read(&a.ca)
            .map_err(|e| DriverError::Config(format!("{}: {e}", a.ca.display())))?;
        let d = Driver::new(
            &a.endpoint,
            &a.region,
            &a.credentials,
            &ca,
            resolver,
            addressing,
        )?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| DriverError::Config(format!("tokio runtime: {e}")))?;
        rt.block_on(rehearse(&d, &a.bucket, a.create_bucket))
    };
    match run() {
        Ok(t) => {
            println!(
                "s3drv-rehearsal: {} ({} of {} steps as expected)",
                if t.failed == 0 { "PASS" } else { "FAIL" },
                t.passed,
                t.passed + t.failed
            );
            if t.failed == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            println!("s3drv-rehearsal: NO DATA ({e})");
            ExitCode::from(2)
        }
    }
}
