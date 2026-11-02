//! `s3-sink`: the D36 null sink (`nv_stx_scenarios::s3load::sink`; T1 pre-registration stage C and the in-session
//! driver falsification). Test tooling; never a product binary. It does NOT authenticate, so it binds 127.0.0.1 unless
//! `--listen` names another address.
//!
//! ```text
//! s3-sink --cert <pem> --key <pem> --size <bytes> [--listen <ip:port>] [--fault flip-byte@N] [--fault bad-etag@N]
//!         [--content random|compressible:<ratio>]
//! ```
//!
//! `--content` (default `random`) must match the driver's, or every GET is a digest mismatch.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

use nv_stx_scenarios::s3load::data::Content;
use nv_stx_scenarios::s3load::sink::{self, Faults, Sink, Stats};
use nv_stx_scenarios::s3load::tls;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

fn arg(a: &[String], n: &str) -> Option<String> {
    a.iter()
        .position(|x| x == n)
        .and_then(|i| a.get(i + 1).cloned())
}

fn usage(e: &str) -> ExitCode {
    eprintln!(
        "s3-sink: {e}\nusage: s3-sink --cert <pem> --key <pem> --size <bytes> [--listen <ip:port>] \
         [--fault flip-byte@N] [--fault bad-etag@N] [--content random|compressible:<ratio>]"
    );
    ExitCode::from(2)
}

/// `flip-byte@N` and `bad-etag@N` (N ≥ 1), each at most once.
fn faults(a: &[String]) -> Result<Faults, String> {
    let mut f = Faults::default();
    for (k, v) in a.iter().zip(a.iter().skip(1)) {
        if k != "--fault" {
            continue;
        }
        let (kind, n) = v
            .split_once('@')
            .ok_or(format!("--fault `{v}` is not kind@N"))?;
        let n: u64 = n
            .parse()
            .ok()
            .filter(|n| *n >= 1)
            .ok_or(format!("--fault `{v}`: N must be ≥ 1"))?;
        let slot = match kind {
            "flip-byte" => &mut f.flip_get,
            "bad-etag" => &mut f.bad_etag_put,
            _ => {
                return Err(format!(
                    "--fault kind `{kind}` is not flip-byte or bad-etag"
                ));
            }
        };
        if slot.replace(n).is_some() {
            return Err(format!("--fault {kind} given twice"));
        }
    }
    Ok(f)
}

fn main() -> ExitCode {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let parsed = (|| -> Result<(std::net::SocketAddr, Arc<Sink>), String> {
        let listen = arg(&a, "--listen")
            .unwrap_or_else(|| "127.0.0.1:8443".into())
            .parse()
            .map_err(|_| "--listen is not ip:port")?;
        let size = arg(&a, "--size")
            .ok_or("--size is required")?
            .parse()
            .map_err(|_| "--size is not a number")?;
        let chain = tls::certs_pem(&PathBuf::from(
            arg(&a, "--cert").ok_or("--cert is required")?,
        ))?;
        let key = tls::key_pem(&PathBuf::from(arg(&a, "--key").ok_or("--key is required")?))?;
        let s = Sink {
            size,
            faults: faults(&a)?,
            stats: Arc::new(Stats::default()),
            tls: tls::server(chain, key)?,
            content: arg(&a, "--content")
                .map(|v| v.parse::<Content>().map_err(|e| format!("--content: {e}")))
                .transpose()?
                .unwrap_or_default(),
        };
        Ok((listen, Arc::new(s)))
    })();
    let (listen, s) = match parsed {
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
    let r = rt.block_on(async move {
        let l = tokio::net::TcpListener::bind(listen).await?;
        eprintln!(
            "s3-sink: listening on {} (no authentication: a sink, not S3)",
            l.local_addr()?
        );
        sink::serve(l, s).await
    });
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("s3-sink: {e}");
            ExitCode::from(1)
        }
    }
}
