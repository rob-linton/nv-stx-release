//! `bed-lease-dump`: a read-only census of a bed's B1 read-lease rows (family `0x1A`), to see how many holders each
//! row lists and whether they are revoked (nv-stx7, D36: B1 stopped caching on nvstx-bench-arm64 with
//! `refused_holders` counted, rows at `MAX_HOLDERS`; XO, 7 November 2026: dump a row before the fix). Bed tooling, built
//! only with `bed-config-source`, never packaged (SEAM-01 INV-WS-50).
//!
//! One snapshot at one TSO, read-only (no lock, no write): the keys (only, no values) of `key_format 0x01` are scanned
//! in pages, and only the lease rows among them (`read_lease::bed_is_lease_row`: a namespace key of family `0x1A`) are
//! read, in small batches, and decoded through CP-019's own row codec (`read_lease::bed_row_holders`). (A value scan
//! overran gRPC's 4 MiB message bound on inline 64 KiB objects, booking #31.) Prints
//! one JSON line: rows, malformed rows, the holder-count histogram, revoked holders, distinct holder nodes, and the
//! `--top` fullest rows (the leased family, the holders' node prefixes and revoked flags). No key or value byte other
//! than the leased family and holder identities is printed.
//!
//! Usage: `bed-lease-dump --pd <host:port> --ca <pem> --cert <pem> --key <pem> [--timeout-ms N] [--top N]
//! [--max-keys N] [--meta-link mtls|loopback-plaintext]`. Exit 0: printed; 3: refused, named; 2: usage.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use nv_stx_cp_019_tikv_metadata::client::{
    MetaCaBundle, MetaLink, MetaTls, install_crypto_provider, link_config,
};
use nv_stx_cp_019_tikv_metadata::read_lease::{bed_is_lease_row, bed_row_holders};

/// `[KEY_FORMAT_V1, domain, tenant16, namespace16]`: the family byte follows (SEAM-03 §3.4).
const FAMILY_AT: usize = 34;
/// Keys per scan page (keys only, so a page stays far below gRPC's 4 MiB message bound).
const PAGE: u32 = 8_192;
/// Lease rows per batch read (each value at most about 512 bytes).
const ROWS_PER_READ: usize = 1_024;

/// One lease row's holders: `(node, token, revoked)`.
type Holders = Vec<([u8; 16], u64, bool)>;

struct Args {
    pd: String,
    link: MetaLink,
    timeout: Duration,
    top: usize,
    max_keys: usize,
}

fn args() -> Result<Args, String> {
    let v: Vec<String> = std::env::args().skip(1).collect();
    let get = |flag: &str| -> Option<String> {
        let i = v.iter().position(|a| a == flag)?;
        v.get(i + 1).cloned()
    };
    let need = |x: Option<String>, flag: &str| x.ok_or_else(|| format!("{flag} is required"));
    let num = |flag: &str, dflt: u64, max: u64| -> Result<u64, String> {
        match get(flag) {
            None => Ok(dflt),
            Some(s) => s
                .parse::<u64>()
                .ok()
                .filter(|n| (1..=max).contains(n))
                .ok_or(format!("{flag} must be 1..={max}")),
        }
    };
    let tls = MetaTls {
        ca: MetaCaBundle::from_meta_plane_pem(PathBuf::from(need(get("--ca"), "--ca")?)),
        cert: PathBuf::from(need(get("--cert"), "--cert")?),
        key: PathBuf::from(need(get("--key"), "--key")?),
    };
    Ok(Args {
        link: MetaLink::named(get("--meta-link").as_deref(), tls)?,
        pd: need(get("--pd"), "--pd")?,
        timeout: Duration::from_millis(num("--timeout-ms", 60_000, 600_000)?),
        top: usize::try_from(num("--top", 5, 100)?).map_err(|e| e.to_string())?,
        max_keys: usize::try_from(num("--max-keys", 20_000_000, 200_000_000)?)
            .map_err(|e| e.to_string())?,
    })
}

#[derive(Default)]
struct Census {
    keys: usize,
    rows: usize,
    malformed: usize,
    revoked: usize,
    by_count: BTreeMap<usize, usize>,
    nodes: HashSet<[u8; 16]>,
    top: Vec<(usize, u8, Holders)>,
}

async fn census(a: &Args) -> Result<Census, String> {
    let pd = vec![a.pd.clone()];
    let cfg = link_config(&a.link, &pd, a.timeout)
        .ok_or("--meta-link loopback-plaintext needs a loopback --pd")?;
    let client = tikv_client::TransactionClient::new_with_config(pd, cfg)
        .await
        .map_err(|e| format!("cannot reach the store through PD: {e}"))?;
    let ts = client
        .current_timestamp()
        .await
        .map_err(|e| format!("no timestamp: {e}"))?;
    let mut snap = client.snapshot(
        ts,
        tikv_client::TransactionOptions::new_optimistic().read_only(),
    );
    let mut c = Census::default();
    let end = vec![0x02u8];
    let mut from = vec![0x01u8];
    let mut rows: Vec<Vec<u8>> = Vec::new();
    loop {
        let page: Vec<Vec<u8>> = snap
            .scan_keys(from.clone()..end.clone(), PAGE)
            .await
            .map_err(|e| format!("the key scan was refused: {e}"))?
            .map(Vec::<u8>::from)
            .collect();
        let n = page.len();
        for k in page {
            c.keys += 1;
            if bed_is_lease_row(&k) {
                rows.push(k.clone());
            }
            // the next page starts just after this key
            from = k;
            from.push(0);
        }
        if n < PAGE as usize {
            break;
        }
        if c.keys >= a.max_keys {
            return Err(format!("more than --max-keys {} keys", a.max_keys));
        }
    }
    for chunk in rows.chunks(ROWS_PER_READ) {
        let got: Vec<tikv_client::KvPair> = snap
            .batch_get(chunk.to_vec())
            .await
            .map_err(|e| format!("the row read was refused: {e}"))?
            .collect();
        for tikv_client::KvPair(k, v) in got {
            let k = Vec::<u8>::from(k);
            c.rows += 1;
            match bed_row_holders(&k, &v) {
                None => c.malformed += 1,
                Some(hs) => {
                    *c.by_count.entry(hs.len()).or_default() += 1;
                    c.revoked += hs.iter().filter(|h| h.2).count();
                    c.nodes.extend(hs.iter().map(|h| h.0));
                    let leased = k.get(FAMILY_AT + 1).copied().unwrap_or(0);
                    c.top.push((hs.len(), leased, hs));
                    c.top.sort_by_key(|x| std::cmp::Reverse(x.0));
                    c.top.truncate(a.top);
                }
            }
        }
    }
    Ok(c)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() -> ExitCode {
    let a = match args() {
        Ok(a) => a,
        Err(e) => {
            let _ = writeln!(
                std::io::stderr(),
                "bed-lease-dump: {e}\nusage: bed-lease-dump --pd <host:port> --ca <pem> --cert <pem> --key <pem> \
                 [--timeout-ms N] [--top N] [--max-keys N]"
            );
            return ExitCode::from(2);
        }
    };
    let refused = |why: &str| {
        let _ = writeln!(
            std::io::stdout(),
            "{}",
            serde_json::json!({"dump": "refused", "why": why})
        );
        ExitCode::from(3)
    };
    if install_crypto_provider().is_err() {
        return refused("the aws-lc-rs crypto provider cannot be installed");
    }
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        return refused("no async runtime");
    };
    let c = match rt.block_on(async { tokio::time::timeout(a.timeout, census(&a)).await }) {
        Ok(Ok(c)) => c,
        Ok(Err(why)) => return refused(&why),
        Err(_) => return refused("the scan did not finish within --timeout-ms"),
    };
    let top: Vec<serde_json::Value> = c
        .top
        .iter()
        .map(|(n, fam, hs)| {
            let list: Vec<String> = hs
                .iter()
                .map(|(node, token, rev)| {
                    let mark = if *rev { ":revoked" } else { "" };
                    format!("{}:{:04x}{mark}", hex(&node[..4]), token >> 48)
                })
                .collect();
            serde_json::json!({"holders": n, "leased_family": format!("0x{fam:02x}"), "list": list})
        })
        .collect();
    let by_count: BTreeMap<String, usize> = c
        .by_count
        .iter()
        .map(|(k, v)| (k.to_string(), *v))
        .collect();
    let o = serde_json::json!({
        "dump": "ok",
        "keys": c.keys,
        "lease_rows": c.rows,
        "malformed": c.malformed,
        "revoked_holders": c.revoked,
        "distinct_nodes": c.nodes.len(),
        "rows_by_holder_count": by_count,
        "fullest": top,
    });
    let _ = writeln!(std::io::stdout(), "{o}");
    ExitCode::SUCCESS
}
