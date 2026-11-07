//! `bed-meta-probe`: proves a bed's TiKV serves a real transactional write and read through PD, the readiness gate of
//! `tools/bed/bed-meta.py` `up` (XO ruling, 6 November 2026: PD's health and TiKV's store state alone are not "serves";
//! the T1-37 dry run's canary PUT failed `MD_QUORUM_UNAVAILABLE` right after a PD/TiKV down and up). Bed tooling, built
//! only with `bed-config-source`, never packaged (SEAM-01 INV-WS-50).
//!
//! One probe: transaction 1 puts a fresh 16-byte random value under a probe key and commits; transaction 2 reads it
//! back, compares, deletes it and commits. The whole probe is bounded by `--timeout-ms`. The probe key lives outside
//! nv-stx's key format (`0xFE`, never `key_format 0x01`), so no record family, scope or decoder can see it, and it is
//! deleted by the probe itself.
//!
//! Usage: `bed-meta-probe --pd <host:port> --ca <pem> --cert <pem> --key <pem> [--timeout-ms N]
//! [--meta-link mtls|loopback-plaintext]` (F: plaintext only to a loopback `--pd`). One JSON line on
//! stdout. Exit 0: served (`{"probe":"ok","ms":…}`); 3: refused, named (`{"probe":"refused","why":…}`); 2: usage.
#![forbid(unsafe_code)]

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_cp_019_tikv_metadata::client::{
    MetaCaBundle, MetaLink, MetaTls, install_crypto_provider, link_config,
};

/// The probe key's prefix: outside SEAM-03 §3.4's `key_format 0x01`, so it is never an nv-stx record.
const PREFIX: &[u8] = b"\xfenvstx-bed-meta-probe/";

struct Args {
    pd: String,
    /// `--meta-link` (F): mutual TLS from `--ca`/`--cert`/`--key`, or plaintext to a loopback PD/TiKV.
    link: MetaLink,
    timeout: Duration,
}

fn args() -> Result<Args, String> {
    let v: Vec<String> = std::env::args().skip(1).collect();
    let get = |flag: &str| -> Option<String> {
        let i = v.iter().position(|a| a == flag)?;
        v.get(i + 1).cloned()
    };
    let need = |x: Option<String>, flag: &str| x.ok_or_else(|| format!("{flag} is required"));
    let pd = need(get("--pd"), "--pd")?;
    let ca = need(get("--ca"), "--ca")?;
    let cert = need(get("--cert"), "--cert")?;
    let key = need(get("--key"), "--key")?;
    let ms = match get("--timeout-ms") {
        None => 10_000,
        Some(s) => s
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=600_000).contains(n))
            .ok_or("--timeout-ms must be 1..=600000")?,
    };
    let tls = MetaTls {
        ca: MetaCaBundle::from_meta_plane_pem(PathBuf::from(ca)),
        cert: PathBuf::from(cert),
        key: PathBuf::from(key),
    };
    Ok(Args {
        link: MetaLink::named(get("--meta-link").as_deref(), tls)?,
        pd,
        timeout: Duration::from_millis(ms),
    })
}

async fn probe(a: &Args, key: Vec<u8>, value: Vec<u8>) -> Result<(), String> {
    let pd = vec![a.pd.clone()];
    let cfg = link_config(&a.link, &pd, a.timeout)
        .ok_or("--meta-link loopback-plaintext needs a loopback --pd")?;
    let client = tikv_client::TransactionClient::new_with_config(pd, cfg)
        .await
        .map_err(|e| format!("cannot reach the store through PD: {e}"))?;
    let mut w = client
        .begin_optimistic()
        .await
        .map_err(|e| format!("cannot begin the write: {e}"))?;
    w.put(key.clone(), value.clone())
        .await
        .map_err(|e| format!("the write was refused: {e}"))?;
    w.commit()
        .await
        .map_err(|e| format!("the write did not commit: {e}"))?;
    let mut r = client
        .begin_optimistic()
        .await
        .map_err(|e| format!("cannot begin the read: {e}"))?;
    let got = r
        .get(key.clone())
        .await
        .map_err(|e| format!("the read was refused: {e}"))?;
    if got.as_deref() != Some(value.as_slice()) {
        let _ = r.rollback().await;
        return Err("the committed write did not read back".into());
    }
    r.delete(key)
        .await
        .map_err(|e| format!("the probe key's delete was refused: {e}"))?;
    r.commit()
        .await
        .map_err(|e| format!("the probe key's delete did not commit: {e}"))?;
    Ok(())
}

fn line(ok: bool, ms: u128, why: Option<&str>) {
    let mut o = serde_json::json!({"probe": if ok { "ok" } else { "refused" }, "ms": ms});
    if let Some(w) = why {
        o["why"] = serde_json::Value::from(w);
    }
    // the one result line; a closed stdout leaves the exit code as the result
    let _ = writeln!(std::io::stdout(), "{o}");
}

fn main() -> ExitCode {
    let a = match args() {
        Ok(a) => a,
        Err(e) => {
            let _ = writeln!(
                std::io::stderr(),
                "bed-meta-probe: {e}\nusage: bed-meta-probe --pd <host:port> --ca <pem> --cert <pem> --key <pem> \
                 [--timeout-ms N]"
            );
            return ExitCode::from(2);
        }
    };
    let t0 = Instant::now();
    let refused = |why: &str| {
        line(false, t0.elapsed().as_millis(), Some(why));
        ExitCode::from(3)
    };
    if install_crypto_provider().is_err() {
        return refused("the aws-lc-rs crypto provider cannot be installed");
    }
    let rng = SystemRandom::new();
    let (mut id, mut value) = ([0u8; 16], vec![0u8; 16]);
    if rng.fill(&mut id).is_err() || rng.fill(&mut value).is_err() {
        return refused("no randomness");
    }
    let mut key = PREFIX.to_vec();
    key.extend_from_slice(&id);
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return refused("no async runtime"),
    };
    let r = rt.block_on(async { tokio::time::timeout(a.timeout, probe(&a, key, value)).await });
    match r {
        Ok(Ok(())) => {
            line(true, t0.elapsed().as_millis(), None);
            ExitCode::SUCCESS
        }
        Ok(Err(why)) => refused(&why),
        Err(_) => refused(&format!(
            "no write and read through PD within {} ms",
            a.timeout.as_millis()
        )),
    }
}
