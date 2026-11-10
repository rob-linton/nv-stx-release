//! `bed-seed-time-policy`: writes the bed's TimePolicy `0x0F` (SEAM-06 §3.15.2), the sources storage's time sampler
//! qualifies against (TrustedTime T2; design note §4: "for the bed only, the launcher seeds the policy (two NTS
//! sources)"). It is bed tooling: built only with `bed-config-source` and never packaged (SEAM-01 INV-WS-50).
//!
//! ```text
//! bed-seed-time-policy --pd <host:port> --ca <pem> --cert <pem> --key <pem> \
//!     --source <id>=<host:port> --source <id>=<host:port> [--source ...] \
//!     --anchor file:<absolute path of a PEM bundle> [--min-agreeing <n>] [--trust-domain <dev-...>] [--meta-link ...]
//! ```
//!
//! In order, stopping at the first refusal (the bed seed tools' order):
//! 1. **Arguments.** Every flag takes one value. `--source` repeats, 2 to 16 times; every source is `nts`, with
//!    `--anchor` as its trust anchor. The tool never writes a test clock, so the policy passes the production rules.
//! 2. **Trust-domain gate**, before any connection. The meta-plane client chain must verify to `--ca`, and its domain
//!    must be `dev-*`.
//! 3. **Private key file**, before any connection.
//! 4. **TiKV.** One transaction (`time_state::seed_time_policy`): generation 1 when no policy is stored, nothing when
//!    the same policy is stored, otherwise generation + 1.
//! 5. **Report.** One JSON line.
//!
//! Exit codes: 0 written (or unchanged), 1 refused, 2 usage.
#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use nv_stx_cp_019_tikv_metadata::bed_source::{DevTrustDomain, read_private_file};
use nv_stx_cp_019_tikv_metadata::client::{
    MetaCaBundle, MetaLink, MetaTls, install_crypto_provider, link_config,
};
use nv_stx_cp_019_tikv_metadata::time_state::{PolicySeed, seed_time_policy};
use nv_stx_identity::names::{LeafUsage, VerifiedLeaf};
use nv_stx_metadata::records::publication::Body;
use nv_stx_metadata::records::time_state::{TimePolicy, TimePolicySource, TimeSourceKind};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, UnixTime};

const USAGE: &str = "usage: bed-seed-time-policy --pd <host:port> --ca <pem> --cert <pem> --key <pem> \
--source <id>=<host:port> --source <id>=<host:port> --anchor file:<abs path> [--min-agreeing <n>] \
[--trust-domain <dev-...>] [--meta-link <mtls|loopback-plaintext>]";
const MAX_KEY_FILE: usize = 16 * 1024;
const STORE_LIMIT: Duration = Duration::from_secs(30);

/// The parsed arguments.
#[derive(Debug)]
struct Args {
    pd: String,
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    sources: Vec<(String, String)>,
    anchor: String,
    min_agreeing: u32,
    trust_domain: Option<String>,
    meta_link: Option<String>,
}

fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Args, String> {
    let mut it = args.into_iter();
    let (mut pd, mut ca, mut cert, mut key, mut anchor) = (None, None, None, None, None);
    let (mut min, mut td, mut link) = (None, None, None);
    let mut sources = Vec::new();
    while let Some(flag) = it.next() {
        let flag = flag.into_string().map_err(|_| "a flag is not UTF-8")?;
        let value = it
            .next()
            .ok_or_else(|| format!("{flag} needs a value"))?
            .into_string()
            .map_err(|_| format!("{flag}'s value is not UTF-8"))?;
        let once = |slot: &mut Option<String>| {
            if slot.replace(value.clone()).is_some() {
                Err(format!("{flag} given twice"))
            } else {
                Ok(())
            }
        };
        match flag.as_str() {
            "--pd" => once(&mut pd)?,
            "--ca" => once(&mut ca)?,
            "--cert" => once(&mut cert)?,
            "--key" => once(&mut key)?,
            "--anchor" => once(&mut anchor)?,
            "--min-agreeing" => once(&mut min)?,
            "--trust-domain" => once(&mut td)?,
            "--meta-link" => once(&mut link)?,
            "--source" => {
                let (id, endpoint) = value
                    .split_once('=')
                    .ok_or("--source is <id>=<host:port>")?;
                sources.push((id.to_owned(), endpoint.to_owned()));
            }
            _ => return Err(format!("unknown flag {flag}")),
        }
    }
    let need = |v: Option<String>, f: &str| v.ok_or_else(|| format!("{f} is required"));
    let anchor = need(anchor, "--anchor")?;
    if !anchor
        .strip_prefix("file:")
        .is_some_and(|p| p.starts_with('/'))
    {
        return Err("--anchor is file:<absolute path>".into());
    }
    if !(2..=16).contains(&sources.len()) {
        return Err("give 2 to 16 --source".into());
    }
    let min_agreeing = match min {
        None => 2,
        Some(m) => m.parse().map_err(|_| "--min-agreeing is a number")?,
    };
    Ok(Args {
        pd: need(pd, "--pd")?,
        ca: need(ca, "--ca")?.into(),
        cert: need(cert, "--cert")?.into(),
        key: need(key, "--key")?.into(),
        sources,
        anchor,
        min_agreeing,
        trust_domain: td,
        meta_link: link,
    })
}

/// The policy the arguments describe; the body and production rules are checked before any connection.
fn policy(a: &Args) -> Result<TimePolicy, String> {
    let p = TimePolicy {
        min_agreeing_sources: a.min_agreeing,
        ..TimePolicy::with_defaults(
            a.sources
                .iter()
                .map(|(id, endpoint)| TimePolicySource {
                    id: id.clone(),
                    kind: TimeSourceKind::Nts as i32,
                    endpoint_ref: endpoint.clone(),
                    trust_anchor_ref: a.anchor.clone(),
                })
                .collect(),
        )
    };
    p.check()
        .map_err(|e| format!("the policy breaks a rule: {e}"))?;
    p.check_production()
        .map_err(|e| format!("the policy breaks a production rule: {e}"))?;
    Ok(p)
}

fn certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let v = CertificateDer::pem_file_iter(path)
        .map_err(|_| format!("{} is not readable PEM", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| format!("{} is not readable PEM", path.display()))?;
    if v.is_empty() {
        return Err(format!("{} holds no certificate", path.display()));
    }
    Ok(v)
}

fn seed(a: &Args) -> Result<String, String> {
    let p = policy(a)?;
    // the gate, before any connection: a production identity never seeds a bed record (SEAM-13 INV-ID-17)
    let leaf = VerifiedLeaf::verify(
        &certs(&a.cert)?,
        &certs(&a.ca)?,
        UnixTime::now(),
        LeafUsage::ClientAuth,
    )
    .map_err(|c| format!("the meta-plane leaf does not verify: {}", c.as_str()))?;
    let domain = DevTrustDomain::from_verified(&leaf, None).map_err(|e| e.to_string())?;
    if a.trust_domain
        .as_deref()
        .is_some_and(|td| td != domain.as_str())
    {
        return Err("--trust-domain differs from the verified leaf's trust domain".into());
    }
    // SEAM-13 INV-ID-14: a key file another user could read or control is never used
    read_private_file(&a.key, MAX_KEY_FILE).map_err(|e| e.to_string())?;
    install_crypto_provider().map_err(|_| "the aws-lc-rs crypto provider cannot be installed")?;
    let tls = MetaTls {
        ca: MetaCaBundle::from_meta_plane_pem(a.ca.clone()),
        cert: a.cert.clone(),
        key: a.key.clone(),
    };
    let link = MetaLink::named(a.meta_link.as_deref(), tls)?;
    let pd = vec![a.pd.clone()];
    let cfg = link_config(&link, &pd, Duration::from_secs(10))
        .ok_or("--meta-link loopback-plaintext needs a loopback --pd")?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| "no async runtime")?;
    let out = rt.block_on(async {
        let write = async {
            let client = tikv_client::TransactionClient::new_with_config(pd, cfg)
                .await
                .map_err(|_| "the metadata store cannot be reached".to_owned())?;
            seed_time_policy(&client, p).await.map_err(|e| {
                format!(
                    "the metadata store refused the policy: {}",
                    e.code().name().unwrap_or("an unregistered code")
                )
            })
        };
        tokio::time::timeout(STORE_LIMIT, write)
            .await
            .unwrap_or_else(|_| {
                Err(
                    "the metadata store did not answer in time (a re-run reports what is stored)"
                        .into(),
                )
            })
    })?;
    let (generation, written) = match out {
        PolicySeed::Written { generation } => (generation, true),
        PolicySeed::Unchanged { generation } => (generation, false),
    };
    Ok(serde_json::json!({
        "time_policy_generation": generation,
        "written": written,
        "sources": a.sources.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
        "min_agreeing_sources": a.min_agreeing,
        "trust_domain": domain.as_str(),
    })
    .to_string())
}

fn run(args: impl IntoIterator<Item = OsString>, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let a = match parse(args) {
        Ok(a) => a,
        Err(m) => {
            let _ = writeln!(err, "bed-seed-time-policy: {m}\n{USAGE}");
            return 2;
        }
    };
    match seed(&a) {
        Ok(line) => {
            let _ = writeln!(out, "{line}");
            0
        }
        Err(m) => {
            let _ = writeln!(err, "bed-seed-time-policy: refused: {m}");
            1
        }
    }
}

fn main() -> std::process::ExitCode {
    let code = run(
        std::env::args_os().skip(1),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    );
    std::process::ExitCode::from(u8::try_from(code).unwrap_or(1))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn args(extra: &[&str]) -> Vec<OsString> {
        let mut v = vec![
            "--pd",
            "127.0.0.1:2379",
            "--ca",
            "/ca.pem",
            "--cert",
            "/c.pem",
            "--key",
            "/k.pem",
            "--anchor",
            "file:/etc/ssl/certs/ca-certificates.crt",
        ];
        v.extend_from_slice(extra);
        v.into_iter().map(OsString::from).collect()
    }

    /// ALLOW: two sources make a production policy. DENY, before any connection: one source, a relative anchor, a
    /// min_agreeing of 1 (a production rule), a repeated single flag and an unknown flag.
    #[test]
    fn the_arguments_make_a_production_policy_or_are_refused() {
        let two = [
            "--source",
            "cloudflare=time.cloudflare.com:4460",
            "--source",
            "netnod=nts.netnod.se:4460",
        ];
        let p = policy(&parse(args(&two)).unwrap()).unwrap();
        assert_eq!(
            (p.sources.len(), p.min_agreeing_sources, p.generation),
            (2, 2, 1)
        );
        assert_eq!(p.sources[0].endpoint_ref, "time.cloudflare.com:4460");
        assert!(parse(args(&two[..2])).is_err());
        let mut rel = args(&two);
        rel[9] = "file:relative.pem".into();
        assert!(parse(rel).is_err());
        let one = [&two[..], &["--min-agreeing", "1"]].concat();
        assert!(policy(&parse(args(&one)).unwrap()).is_err());
        assert!(parse(args(&[&two[..], &["--pd", "x"]].concat())).is_err());
        assert!(parse(args(&[&two[..], &["--bogus", "x"]].concat())).is_err());
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run(args(&two[..2]), &mut out, &mut err), 2);
    }
}
