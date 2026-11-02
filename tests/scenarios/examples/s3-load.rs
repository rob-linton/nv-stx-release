//! `s3-load`: the D36 T1 S3 load driver (`nv_stx_scenarios::s3load::driver`; T1 pre-registration
//! `tests/benchmarks/d36-raw-s3/t1/PREREGISTRATION.md`). Test tooling, built off the bed; never a product binary.
//!
//! ```text
//! s3-load --connect <ip:port> --host <tls name> --ca <pem> --creds <0600 file> --bucket <b>
//!         --mode put|get|populate --size <bytes> [--objects N] [--concurrency N] [--seed N]
//!         [--warmup-s S] [--windows N] [--window-s S] [--limit N] [--region R] --out <jsonl>
//! ```
//!
//! Before and after the run it probes `HEAD /health` (a failed probe exits 3: NO DATA). It writes one JSON line per
//! window and a summary line, and exits 0 on a clean run, 1 on a product failure (a read-back mismatch), 2 on a usage
//! error and 3 on NO DATA. Credentials come only from the 0600 file, never from argv or the environment. There is no
//! way to skip server verification; plain HTTP exists for tests only (`--plain` with `NVSTX_S3LOAD_TEST=1`).
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

use nv_stx_scenarios::s3load::driver::{self, Config, Mode, Target};
use nv_stx_scenarios::s3load::tls;
use nv_stx_scenarios::sigv4::Credentials;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

fn arg(a: &[String], n: &str) -> Option<String> {
    a.iter()
        .position(|x| x == n)
        .and_then(|i| a.get(i + 1).cloned())
}

fn num<T: std::str::FromStr>(a: &[String], n: &str, d: Option<T>) -> Result<T, String> {
    match arg(a, n) {
        Some(v) => v.parse().map_err(|_| format!("{n} `{v}` is not a number")),
        None => d.ok_or_else(|| format!("{n} is required")),
    }
}

fn usage(e: &str) -> ExitCode {
    eprintln!(
        "s3-load: {e}\nusage: s3-load --connect <ip:port> --host <name> --ca <pem> --creds <0600 file> --bucket <b> \
         --mode put|get|populate --size <bytes> [--objects N] [--concurrency N] [--seed N] [--warmup-s S] \
         [--windows N] [--window-s S] [--limit N] [--region R] --out <jsonl>"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let mode = match arg(&a, "--mode").as_deref() {
        Some("put") => Mode::Put,
        Some("get") => Mode::Get,
        Some("populate") => Mode::Populate,
        _ => return usage("--mode must be put, get or populate"),
    };
    let plain = a.iter().any(|x| x == "--plain");
    if plain && std::env::var("NVSTX_S3LOAD_TEST").as_deref() != Ok("1") {
        return usage("--plain is test-only (NVSTX_S3LOAD_TEST=1)");
    }
    let parsed = (|| -> Result<(Target, Config, PathBuf), String> {
        let addr = arg(&a, "--connect")
            .ok_or("--connect is required")?
            .parse()
            .map_err(|_| "--connect is not ip:port")?;
        let host = arg(&a, "--host").ok_or("--host is required")?;
        let creds = Credentials::from_file(&PathBuf::from(
            arg(&a, "--creds").ok_or("--creds is required")?,
        ))
        .map_err(|e| e.to_string())?;
        let tls = if plain {
            None
        } else {
            Some(tls::client(tls::certs_pem(&PathBuf::from(
                arg(&a, "--ca").ok_or("--ca is required")?,
            ))?)?)
        };
        let t = Target {
            addr,
            host,
            tls,
            bucket: arg(&a, "--bucket").ok_or("--bucket is required")?,
            region: arg(&a, "--region").unwrap_or_else(|| "us-east-1".into()),
            creds,
        };
        let c = Config {
            mode,
            size: num(&a, "--size", None)?,
            seed: num(&a, "--seed", Some(20261110))?,
            concurrency: num(&a, "--concurrency", Some(16))?,
            objects: num(&a, "--objects", Some(0))?,
            limit: arg(&a, "--limit")
                .map(|v| v.parse())
                .transpose()
                .map_err(|_| "--limit is not a number")?,
            warmup: Duration::from_secs_f64(num(&a, "--warmup-s", Some(60.0))?),
            windows: num(&a, "--windows", Some(10))?,
            window: Duration::from_secs_f64(num(&a, "--window-s", Some(120.0))?),
        };
        Ok((
            t,
            c,
            PathBuf::from(arg(&a, "--out").ok_or("--out is required")?),
        ))
    })();
    let (t, c, out) = match parsed {
        Ok(v) => v,
        Err(e) => return usage(&e),
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return usage(&format!("runtime: {e}")),
    };
    let result = rt.block_on(async {
        let pre = driver::probe(&t).await;
        if pre != Ok(200) {
            return Err(format!("harness: probe before the run: {pre:?}"));
        }
        let r = driver::run(t.clone(), c.clone()).await?;
        let post = driver::probe(&t).await;
        if post != Ok(200) {
            return Err(format!("harness: probe after the run: {post:?}"));
        }
        Ok(r)
    });
    let r = match result {
        Ok(r) => r,
        Err(e) => {
            eprintln!("s3-load: NO DATA: {e}");
            return ExitCode::from(3);
        }
    };
    let mut lines = Vec::new();
    for w in &r.windows {
        lines.push(serde_json::json!({
            "kind": "s3load.window", "index": w.index, "mode": format!("{:?}", c.mode).to_lowercase(),
            "size": c.size, "concurrency": c.concurrency, "credited_bytes": w.tally.credited_bytes,
            "credited_objects": w.tally.credited_objects, "acked_bytes": w.acked_bytes, "refused": w.tally.refused,
            "gb_per_s": w.gb_per_s, "p50_ms": w.p50_ms, "p99_ms": w.p99_ms,
        }));
    }
    lines.push(serde_json::json!({
        "kind": "s3load.summary", "mode": format!("{:?}", c.mode).to_lowercase(), "size": c.size,
        "concurrency": c.concurrency, "seed": c.seed, "credited_bytes": r.total.credited_bytes,
        "credited_objects": r.total.credited_objects, "refused": r.total.refused, "warmup_ops": r.warmup_ops,
        "readback_checked": r.readback_checked, "readback_failed": r.readback_failed,
        "product_failure": r.product_failure, "verifies_server": t.tls.is_some(),
    }));
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    if let Err(e) = std::fs::write(&out, &text) {
        eprintln!("s3-load: {}: {e}", out.display());
        return ExitCode::from(3);
    }
    print!("{text}");
    if r.product_failure {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
