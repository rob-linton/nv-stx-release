//! The bed TimePolicy seed tool (`examples/bed-seed-time-policy`) end to end over an in-memory writer: its arguments,
//! and its trust-domain gate before the one store write (the bed seed tools' gate, as `bed_seed_binding_tool`'s
//! `a_production_leaf_is_refused_before_any_write`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[allow(dead_code)]
#[path = "../examples/bed-seed-time-policy/seed.rs"]
mod seed;
mod support;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use nv_stx_cp_019_tikv_metadata::time_state::PolicySeed;
use nv_stx_metadata::records::time_state::{TimePolicy, TimeSourceKind};
use support::{Dir, pki_files};

const ANCHOR: &str = "file:/etc/ssl/certs/ca-certificates.crt";

/// Records every policy it is asked to write and answers `Written` at generation 1; the only "connection".
#[derive(Default)]
struct Recording {
    seeds: Mutex<Vec<TimePolicy>>,
}

impl Recording {
    fn calls(&self) -> usize {
        self.seeds.lock().unwrap().len()
    }
}

impl seed::PolicyWriter for Recording {
    fn seed(&self, _a: &seed::Args, policy: TimePolicy) -> Result<PolicySeed, String> {
        self.seeds.lock().unwrap().push(policy);
        Ok(PolicySeed::Written { generation: 1 })
    }
}

struct Inputs {
    _d: Dir,
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
}

fn inputs(tag: &str, domain: &str) -> Inputs {
    let d = Dir::new(&format!("time-policy-{tag}"));
    let (ca, cert, key) = pki_files(&d, domain);
    Inputs {
        _d: d,
        ca,
        cert,
        key,
    }
}

/// A valid run's arguments with two sources, then `extra`.
fn argv(ca: &Path, cert: &Path, key: &Path, extra: &[&str]) -> Vec<OsString> {
    let p = |x: &Path| x.display().to_string();
    let mut v = vec![
        "--pd".to_string(),
        "127.0.0.1:1".to_string(),
        "--ca".to_string(),
        p(ca),
        "--cert".to_string(),
        p(cert),
        "--key".to_string(),
        p(key),
        "--anchor".to_string(),
        ANCHOR.to_string(),
        "--source".to_string(),
        "cloudflare=time.cloudflare.com:4460".to_string(),
        "--source".to_string(),
        "netnod=nts.netnod.se:4460".to_string(),
    ];
    v.extend(extra.iter().map(|s| (*s).to_string()));
    v.into_iter().map(OsString::from).collect()
}

fn run_with(args: Vec<OsString>, w: &dyn seed::PolicyWriter) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = seed::run_with(args, &mut out, &mut err, w);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// DENY: a production identity (a verified leaf outside `dev-*`) is refused before the store write, so before any
/// connection; so is a dev leaf whose domain is not the `--trust-domain` asked for.
#[test]
fn a_production_leaf_is_refused_before_any_connection() {
    let rec = Recording::default();
    let i = inputs("prod", "prod");
    let (code, out, err) = run_with(argv(&i.ca, &i.cert, &i.key, &[]), &rec);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(out.is_empty(), "{out}");
    assert_eq!(rec.calls(), 0, "the writer was called");
    let d = inputs("other", "dev-t1");
    let (code, out, err) = run_with(
        argv(&d.ca, &d.cert, &d.key, &["--trust-domain", "dev-t2"]),
        &rec,
    );
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(err.contains("--trust-domain"), "{err}");
    assert!(out.is_empty(), "{out}");
    assert_eq!(rec.calls(), 0, "the writer was called");
}

/// ALLOW: a dev-domain leaf proceeds to exactly one store write, of the NTS policy the arguments describe, and the
/// report names the verified domain.
#[test]
fn a_dev_leaf_proceeds_to_the_one_store_write() {
    let rec = Recording::default();
    let i = inputs("dev", "dev-t1");
    let (code, out, err) = run_with(
        argv(&i.ca, &i.cert, &i.key, &["--trust-domain", "dev-t1"]),
        &rec,
    );
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    assert_eq!(rec.calls(), 1);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 1, "{out}");
    let r: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(r["trust_domain"], "dev-t1");
    assert_eq!(r["written"], true);
    assert_eq!(r["time_policy_generation"], 1);
    assert_eq!(r["sources"], serde_json::json!(["cloudflare", "netnod"]));
    let seeds = rec.seeds.lock().unwrap();
    let p = &seeds[0];
    assert_eq!(p.min_agreeing_sources, 2);
    assert!(
        p.sources
            .iter()
            .all(|s| s.kind == TimeSourceKind::Nts as i32 && s.trust_anchor_ref == ANCHOR),
        "{p:?}"
    );
    assert_eq!(p.sources[1].endpoint_ref, "nts.netnod.se:4460");
}

/// ALLOW: two `host:port` sources (a name or an IP literal) make a production policy. DENY, before any connection,
/// as usage: one source, a relative anchor, a repeated single flag, an unknown flag, and every endpoint storage's
/// sampler could never dial (no port, an empty host, port 0, a port past 65535, a bracketed IPv6 literal, no `=`);
/// a min_agreeing of 1 breaks a production rule.
#[test]
fn the_arguments_make_a_production_policy_or_are_refused() {
    let (ca, cert, key) = (
        Path::new("/ca.pem"),
        Path::new("/c.pem"),
        Path::new("/k.pem"),
    );
    let a = seed::parse(argv(ca, cert, key, &[])).unwrap();
    let p = seed::policy(&a).unwrap();
    assert_eq!(
        (p.sources.len(), p.min_agreeing_sources, p.generation),
        (2, 2, 1)
    );
    assert_eq!(p.sources[0].endpoint_ref, "time.cloudflare.com:4460");
    let ip = seed::parse(argv(ca, cert, key, &["--source", "lab=192.0.2.7:4460"])).unwrap();
    assert_eq!(ip.sources.len(), 3);
    let mut one = argv(ca, cert, key, &[]);
    one.truncate(12);
    assert!(seed::parse(one).is_err());
    let mut rel = argv(ca, cert, key, &[]);
    rel[9] = "file:relative.pem".into();
    assert!(seed::parse(rel).is_err());
    for bad in [
        "x=time.example",
        "x=:4460",
        "x=time.example:0",
        "x=time.example:65536",
        "x=time.example:ntp",
        "x=[::1]:4460",
        "x=a b:4460",
        "time.example:4460",
    ] {
        let rec = Recording::default();
        let (code, _, err) = run_with(argv(ca, cert, key, &["--source", bad]), &rec);
        assert_eq!(code, seed::EXIT_USAGE, "{bad}: {err}");
        assert!(err.contains("--source"), "{bad}: {err}");
        assert_eq!(rec.calls(), 0);
    }
    let min1 = seed::parse(argv(ca, cert, key, &["--min-agreeing", "1"])).unwrap();
    assert!(seed::policy(&min1).is_err());
    assert!(seed::parse(argv(ca, cert, key, &["--pd", "x"])).is_err());
    assert!(seed::parse(argv(ca, cert, key, &["--bogus", "x"])).is_err());
}
