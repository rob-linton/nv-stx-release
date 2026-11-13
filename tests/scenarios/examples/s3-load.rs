//! `s3-load`: the D36 T1 S3 load driver (`nv_stx_scenarios::s3load::driver`; T1 pre-registration
//! `tests/benchmarks/d36-raw-s3/t1/PREREGISTRATION.md`). Test tooling, built off the bed; never a product binary.
//!
//! ```text
//! s3-load --connect <ip:port> --host <tls name> --ca <pem> --creds <0600 file> --bucket <b>
//!         --mode put|get|populate --size <bytes> [--objects N] [--concurrency N] [--seed N]
//!         [--warmup-s S] [--windows N] [--window-s S] [--limit N] [--region R] [--health-path P]
//!         [--health-probe head|canary] [--content random|compressible:<ratio>]
//!         [--cuobject <device>:<port>:<gid index>] [--range-tail N] --out <jsonl>
//! ```
//!
//! `--cuobject` (RDMA R4, development-only; `host-attached-unqualified-client`) moves every body by RDMA: each worker
//! registers one host region of `--size` bytes on that RDMA device (rdma-core, user level, no sudo) and sends its P-5
//! descriptor as the signed `x-amz-rdma-token` (`driver::Target::direct`); read-back stays on TLS. Wire compatibility
//! with NVIDIA's cuObjClient is a HYPOTHESIS.
//!
//! `--range-tail N` (GET only) asks each GET for the object's last N bytes (`Range: bytes=-N`) and checks the `206`'s
//! bytes against the generated content; the op is credited N bytes.
//!
//! `--content` (default `random`) picks the object bytes (`s3load::data::Content`); the summary records it.
//!
//! Before and after the run it probes the server (a failed probe exits 3: NO DATA): `--health-probe head` (the default)
//! is `HEAD <--health-path>` (default `/health`); `canary` is a signed PUT and GET of the canary object
//! (`driver::HealthProbe::Canary`), for nv-stx-lb, which serves no unauthenticated route. It writes one JSON line per
//! window and a summary line, and exits 0 on a clean run, 1 on a product failure (a read-back mismatch), 2 on a usage
//! error and 3 on NO DATA. Credentials come only from the 0600 file, never from argv or the environment. There is no
//! way to skip server verification and no plain-HTTP mode.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

use nv_stx_cuobject_rdma::{DEFAULT_DC_KEY, HostRegion};
use nv_stx_scenarios::s3load::data::Content;
use nv_stx_scenarios::s3load::driver::{
    self, Config, DirectRegion, DirectRegions, HealthProbe, Mode, Target,
};
use nv_stx_scenarios::s3load::tls;
use nv_stx_scenarios::sigv4::Credentials;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

/// One worker's cuObject region: a DCT-backed host region (`nv_stx_cuobject_rdma::HostRegion`).
struct Region(HostRegion);

impl DirectRegion for Region {
    fn descriptor(&self) -> &str {
        self.0.descriptor()
    }
    fn read(&self, n: usize, f: &mut dyn FnMut(&[u8])) -> bool {
        self.0.read_with(n, |b| f(b))
    }
    fn write(&mut self, n: usize, f: &mut dyn FnMut(&mut [u8])) -> bool {
        self.0.write_with(n, |b| f(b))
    }
}

/// `--cuobject DEVICE:PORT:GID_INDEX`: opens one region per worker, sized to the object (P-5 sizes are `u32`).
fn regions(spec: &str) -> Result<DirectRegions, String> {
    let mut it = spec.split(':');
    let (Some(device), Some(port), Some(gid), None) = (it.next(), it.next(), it.next(), it.next())
    else {
        return Err(format!("--cuobject `{spec}` is not DEVICE:PORT:GID_INDEX"));
    };
    let port: u8 = port
        .parse()
        .map_err(|_| format!("--cuobject port `{port}`"))?;
    let gid: u8 = gid
        .parse()
        .map_err(|_| format!("--cuobject GID index `{gid}`"))?;
    let device = device.to_owned();
    Ok(Arc::new(move |_worker, size| {
        let size = u32::try_from(size)
            .map_err(|_| format!("a cuObject region holds at most {} bytes (P-5)", u32::MAX))?;
        HostRegion::open(&device, port, gid, size, DEFAULT_DC_KEY, 0)
            .map(|r| Box::new(Region(r)) as Box<dyn DirectRegion>)
            .map_err(|e| e.to_string())
    }))
}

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
         [--windows N] [--window-s S] [--limit N] [--region R] [--health-path P] \
         [--health-probe head|canary] [--content random|compressible:<ratio>] [--no-populate-readback] \
         [--range-tail N] \
         --out <jsonl>"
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
        // server verification is not optional: the CLI has no plain or no-verify path (SEAM-01 INV-WS-53)
        let tls = tls::client(tls::certs_pem(&PathBuf::from(
            arg(&a, "--ca").ok_or("--ca is required")?,
        ))?)?;
        let t = Target {
            addr,
            host,
            tls,
            bucket: arg(&a, "--bucket").ok_or("--bucket is required")?,
            region: arg(&a, "--region").unwrap_or_else(|| "us-east-1".into()),
            creds,
            health_path: arg(&a, "--health-path").unwrap_or_else(|| "/health".into()),
            health_probe: match arg(&a, "--health-probe").as_deref() {
                None | Some("head") => HealthProbe::Head,
                Some("canary") => HealthProbe::Canary,
                Some(v) => return Err(format!("--health-probe `{v}` is not head or canary")),
            },
            direct: arg(&a, "--cuobject").as_deref().map(regions).transpose()?,
            stage_hook: None,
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
            content: arg(&a, "--content")
                .map(|v| v.parse::<Content>().map_err(|e| format!("--content: {e}")))
                .transpose()?
                .unwrap_or_default(),
            // a flag, not a value: present means no read-back, and only a populate may skip it
            populate_readback: !a.iter().any(|x| x == "--no-populate-readback"),
            range_tail: arg(&a, "--range-tail")
                .map(|v| v.parse())
                .transpose()
                .map_err(|_| "--range-tail is not a number")?,
        };
        if !c.populate_readback && c.mode != Mode::Populate {
            return Err("--no-populate-readback is for --mode populate only".into());
        }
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
    let t_direct = t.direct.is_some();
    // the staging preflight: a timed PUT that cannot hold its staged bodies is refused by name before any request
    // (fail closed when MemAvailable cannot be read), never killed mid-run with no record
    let staged = driver::staged_bytes(c.mode, t_direct, c.concurrency, c.size);
    if staged > 0 {
        let avail = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|m| driver::mem_available(&m));
        let why = match avail {
            Some(a) => driver::stage_refusal(staged, a),
            None => Some(
                "harness: no MemAvailable in /proc/meminfo for the PUT staging preflight".into(),
            ),
        };
        if let Some(why) = why {
            eprintln!("s3-load: NO DATA: {why}");
            return ExitCode::from(3);
        }
    }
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
    // the first transport refusal texts (record-only; `Tally::transport_errors`), only where there is one
    let with_transport = |mut v: serde_json::Value, t: &nv_stx_scenarios::s3load::count::Tally| {
        if !t.transport_errors.is_empty() {
            v["transport_errors"] = serde_json::json!(t.transport_errors);
        }
        v
    };
    for w in &r.windows {
        lines.push(with_transport(serde_json::json!({
            "kind": "s3load.window", "index": w.index, "mode": format!("{:?}", c.mode).to_lowercase(),
            "size": c.size, "concurrency": c.concurrency, "credited_bytes": w.tally.credited_bytes,
            "credited_objects": w.tally.credited_objects, "acked_bytes": w.acked_bytes, "refused": w.tally.refused,
            "gb_per_s": w.gb_per_s, "prorated_bytes": w.prorated_bytes, "prorated_gb_per_s": w.prorated_gb_per_s,
            "p50_ms": w.p50_ms, "p99_ms": w.p99_ms,
            "t_start_unix": w.t_start_unix, "t_end_unix": w.t_end_unix,
        }), &w.tally));
    }
    lines.push(with_transport(serde_json::json!({
        "kind": "s3load.summary", "mode": format!("{:?}", c.mode).to_lowercase(), "size": c.size,
        "concurrency": c.concurrency, "seed": c.seed, "content": c.content.to_string(), "cuobject": t_direct,
        "credited_bytes": r.total.credited_bytes, "prorated_bytes": r.prorated_bytes,
        "verified_bytes": r.verified_bytes,
        "credited_objects": r.total.credited_objects, "refused": r.total.refused, "warmup_ops": r.warmup_ops,
        "late_ops": r.late_ops, "first_completion_ms": r.first_completion_ms, "connects": r.connects, "readback_checked": r.readback_checked, "readback_failed": r.readback_failed,
        "product_failure": r.product_failure,
    }), &r.total));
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
