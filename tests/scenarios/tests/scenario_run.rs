//! `scenario run` (WP-D1-09 task 1; `src/scenario/run.rs`) against an in-process HTTPS S3 double with a test CA, on
//! loopback. The double keeps objects in memory, refuses an unsigned request, and can be broken on purpose: a flipped
//! byte in every GET body, `501 NotImplemented` for chosen methods, or no answer at all for one method. Every produced record is checked by the validator
//! `cargo xtask evidence validate` runs (`nv_stx_testkit::evidence::{parse, validate}`) and, independently, against
//! the keys and vocabularies of `schemas/evidence/run-record.v1.schema.json`.
//!
//! PRESERVE: the intact double gives `Pass`. DENY: the flipped-byte double (a deliberately broken double) gives
//! `ProductFailure` naming the GET; the 501 double gives `Unsupported`; a closed port gives `NoData` with no step run.
//!
//! Cleanup (`run.rs` module docs): every non-`Pass` run that sent a PUT and did not delete the key sends one cleanup
//! DELETE and records it in `steps.json.raw` `cleanup`; a refused cleanup is recorded `deleted: false` and changes no
//! outcome; a `Pass` records none.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_scenarios::s3load::{http1, tls};
use nv_stx_scenarios::scenario::Scenario;
use nv_stx_scenarios::scenario::run::{
    self, CleanupReport, Endpoint, Options, RunOutput, StepResult,
};
use nv_stx_scenarios::sigv4::Credentials;
use nv_stx_testkit::evidence::{self, Level, Outcome, ProbeResult};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufStream};

const SHIPPED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/s3/put-get-head-delete/scenario.toml"
);
const REVISION: &str = "0123456789abcdef0123456789abcdef01234567";
const ACCESS_KEY: &str = "AKIDEXAMPLE";
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"; // the AWS documentation example key

/// A CA and a `localhost` leaf it signed: (CA DER, server chain, server key).
fn pki() -> (
    CertificateDer<'static>,
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
) {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_der = ca_params.self_signed(&ca_key).unwrap().der().clone();
    let issuer = Issuer::new(ca_params, ca_key);
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    (
        ca_der.clone(),
        vec![leaf.der().clone(), ca_der],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

/// RFC 7468 PEM text of `der` (rcgen's `pem` feature is not enabled in the workspace).
fn pem(label: &str, der: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in der.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            text.push(if i <= chunk.len() {
                char::from(B64[((n >> (18 - 6 * i)) & 63) as usize])
            } else {
                '='
            });
        }
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in text.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

#[derive(Debug, Clone, Copy, Default)]
struct Faults {
    /// Flip one byte in the middle of every GET body (a deliberately broken double).
    flip_get: bool,
    /// Answer every request of these methods `501 NotImplemented`.
    not_implemented: &'static [&'static str],
    /// Never answer a request of this method (the connection stays open, silent).
    hang: Option<&'static str>,
    /// Answer every PUT with this status line and store nothing (e.g. "403 Forbidden", "503 Service Unavailable").
    fail_put: Option<&'static str>,
}

struct Double {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    faults: Faults,
    tls: Arc<rustls::ServerConfig>,
    /// Every request line served, in order.
    log: Mutex<Vec<String>>,
}

async fn respond<W: AsyncWrite + Unpin>(
    w: &mut W,
    status: &str,
    len: usize,
    body: &[u8],
) -> std::io::Result<()> {
    http1::write_head(
        w,
        &format!("HTTP/1.1 {status}"),
        &[("content-length".into(), len.to_string())],
    )
    .await?;
    w.write_all(body).await?;
    w.flush().await
}

fn s3_error(code: &str) -> Vec<u8> {
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{code}</Code><Message>m</Message></Error>")
        .into_bytes()
}

async fn conn<S: AsyncRead + AsyncWrite + Unpin>(
    mut c: BufStream<S>,
    d: &Double,
) -> std::io::Result<()> {
    while let Some(raw) = http1::read_head(&mut c).await? {
        let req = http1::parse_request(&raw)?;
        d.log
            .lock()
            .unwrap()
            .push(format!("{} {}", req.method, req.target));
        let mut body = Vec::new();
        let fr = http1::framing(&req.headers, false)?;
        http1::read_body(&mut c, fr, 8 << 20, |b| body.extend_from_slice(b)).await?;
        let signed = http1::header(&req.headers, "authorization")
            .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"))
            && http1::header(&req.headers, "x-amz-date").is_some();
        let (path, query) = req
            .target
            .split_once('?')
            .unwrap_or((req.target.as_str(), ""));
        let key = path.splitn(3, '/').nth(2).map(str::to_owned);
        if !signed {
            let e = s3_error("AccessDenied");
            respond(&mut c, "403 Forbidden", e.len(), &e).await?;
            continue;
        }
        if d.faults.hang == Some(req.method.as_str()) {
            std::future::pending::<()>().await;
        }
        if d.faults.not_implemented.contains(&req.method.as_str()) {
            let e = s3_error("NotImplemented");
            // a HEAD answer carries no body
            let b: &[u8] = if req.method == "HEAD" { b"" } else { &e };
            respond(&mut c, "501 Not Implemented", e.len(), b).await?;
            continue;
        }
        if let (Some(status), "PUT") = (d.faults.fail_put, req.method.as_str()) {
            let e = s3_error("Refused");
            respond(&mut c, status, e.len(), &e).await?;
            continue;
        }
        let found = key
            .as_ref()
            .and_then(|k| d.objects.lock().unwrap().get(k).cloned());
        match (req.method.as_str(), key, found) {
            ("PUT", Some(k), _) => {
                d.objects.lock().unwrap().insert(k, body);
                http1::write_head(
                    &mut c,
                    "HTTP/1.1 200 OK",
                    &[
                        ("etag".into(), "\"e\"".into()),
                        ("content-length".into(), "0".into()),
                    ],
                )
                .await?;
                c.flush().await?;
            }
            ("GET", Some(_), Some(mut obj)) => {
                if d.faults.flip_get && !obj.is_empty() {
                    let mid = obj.len() / 2;
                    obj[mid] ^= 0xff;
                }
                respond(&mut c, "200 OK", obj.len(), &obj).await?;
            }
            ("HEAD", Some(_), Some(obj)) => respond(&mut c, "200 OK", obj.len(), b"").await?,
            ("GET", Some(_), None) => {
                let e = s3_error("NoSuchKey");
                respond(&mut c, "404 Not Found", e.len(), &e).await?;
            }
            ("HEAD", Some(_), None) => respond(&mut c, "404 Not Found", 0, b"").await?,
            ("DELETE", Some(k), _) => {
                d.objects.lock().unwrap().remove(&k);
                respond(&mut c, "204 No Content", 0, b"").await?;
            }
            ("GET", None, _) if query.contains("list-type=2") => {
                let prefix = query
                    .split('&')
                    .find_map(|p| p.strip_prefix("prefix="))
                    .unwrap_or("")
                    .replace("%2F", "/");
                let keys: String = d
                    .objects
                    .lock()
                    .unwrap()
                    .keys()
                    .filter(|k| k.starts_with(&prefix))
                    .map(|k| format!("<Contents><Key>{k}</Key></Contents>"))
                    .collect();
                let x = format!("<ListBucketResult>{keys}</ListBucketResult>").into_bytes();
                respond(&mut c, "200 OK", x.len(), &x).await?;
            }
            _ => respond(&mut c, "400 Bad Request", 0, b"").await?,
        }
    }
    Ok(())
}

struct Bed {
    rt: tokio::runtime::Runtime,
    ep: Endpoint,
    double: Arc<Double>,
    ca: CertificateDer<'static>,
}

fn bed(faults: Faults) -> Bed {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (ca, chain, key) = pki();
    let double = Arc::new(Double {
        objects: Mutex::new(BTreeMap::new()),
        faults,
        tls: tls::server(chain, key).unwrap(),
        log: Mutex::new(Vec::new()),
    });
    let l = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = l.local_addr().unwrap();
    let d = double.clone();
    rt.spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            let d = d.clone();
            tokio::spawn(async move {
                if let Ok(t) = tokio_rustls::TlsAcceptor::from(d.tls.clone())
                    .accept(tcp)
                    .await
                {
                    let _ = conn(BufStream::new(t), &d).await;
                }
            });
        }
    });
    let ep = Endpoint {
        addr,
        host: "localhost".into(),
        tls: tls::client(vec![ca.clone()]).unwrap(),
        bucket: "scen".into(),
        region: "us-east-1".into(),
        creds: Credentials::new(ACCESS_KEY, SECRET),
    };
    Bed { rt, ep, double, ca }
}

fn opts() -> Options {
    Options {
        level: Level::Unit,
        source_revision: REVISION.into(),
        dev_limitations: Vec::new(),
        step_timeout: Duration::from_secs(20),
    }
}

fn shipped() -> Scenario {
    Scenario::load(Path::new(SHIPPED)).unwrap()
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-scenario-run-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// The independent oracle: the record's keys and vocabularies against the committed JSON schema itself.
fn schema_check(v: &serde_json::Value) {
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../schemas/evidence/run-record.v1.schema.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let props = schema["properties"].as_object().unwrap();
    let rec = v.as_object().unwrap();
    for k in rec.keys() {
        assert!(
            props.contains_key(k),
            "record key `{k}` is not in run-record.v1"
        );
    }
    for k in schema["required"].as_array().unwrap() {
        assert!(
            rec.contains_key(k.as_str().unwrap()),
            "required key {k} missing"
        );
    }
    assert_eq!(v["schema"], props["schema"]["const"]);
    for (field, allowed) in [
        ("outcome", &props["outcome"]["enum"]),
        ("level", &props["level"]["enum"]),
        ("purpose", &props["purpose"]["enum"]),
    ] {
        assert!(
            allowed.as_array().unwrap().contains(&v[field]),
            "{field} {} is not in the schema's enum",
            v[field]
        );
    }
    let probe_statuses = ["Healthy", "Unhealthy", "Unreachable"];
    for list in ["health_pre", "health_post"] {
        for p in v[list].as_array().unwrap() {
            assert!(probe_statuses.contains(&p["result"]["status"].as_str().unwrap()));
        }
    }
    for b in v["raw_results"].as_array().unwrap() {
        let mut keys: Vec<&str> = b.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["bytes", "path", "sha256"]);
    }
}

/// Writes the run like the CLI does, reads it back, and validates it: the `xtask evidence validate` rules, the JSON
/// schema's keys, and the raw result's pinned digest. Returns the record as read back.
fn validated(o: &RunOutput, tag: &str) -> (serde_json::Value, evidence::Verdict) {
    let dir = scratch(tag);
    let path = run::write(&dir, o).unwrap();
    assert!(
        run::write(&dir, o).is_err(),
        "a written record is never replaced"
    );
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let r = evidence::parse(&v).unwrap();
    let verdict = evidence::validate(&r);
    assert!(verdict.is_valid(), "invalid record: {:?}", verdict.errors);
    schema_check(&v);
    let raw = std::fs::read(dir.join(run::STEPS_RAW)).unwrap();
    assert_eq!(r.raw_results.len(), 1);
    assert_eq!(
        r.raw_results[0].sha256,
        nv_stx_testkit::runner::sha256_hex(&raw)
    );
    assert_eq!(r.raw_results[0].bytes, raw.len() as u64);
    assert_eq!(
        r.raw_results[0].path,
        format!("evidence/runs/{}/{}", r.run_id, run::STEPS_RAW)
    );
    let text = String::from_utf8(raw).unwrap() + &serde_json::to_string(&v).unwrap();
    assert!(!text.contains(SECRET), "the secret reached the evidence");
    let _ = std::fs::remove_dir_all(&dir);
    (v, verdict)
}

/// `steps.json.raw`'s `cleanup`, read from the bytes the record pins (`validated` checks the pin).
fn raw_cleanup(o: &RunOutput) -> Vec<serde_json::Value> {
    let raw: serde_json::Value = serde_json::from_slice(&o.steps_raw).unwrap();
    raw["cleanup"]
        .as_array()
        .expect("steps.json.raw has a `cleanup` array")
        .clone()
}

const OBJECT: &str = "scenarios/s3/put-get-head-delete/object-1";

fn results(o: &RunOutput) -> Vec<StepResult> {
    o.steps.iter().map(|s| s.result).collect()
}

#[test]
fn all_steps_as_expected_is_a_pass() {
    let b = bed(Faults::default());
    let o = b.rt.block_on(run::run(&shipped(), &b.ep, &opts()));
    assert_eq!(o.record.outcome, Outcome::Pass, "{:?}", o.steps);
    assert_eq!(results(&o), [StepResult::AsExpected; 6]);
    let observed: Vec<Option<u16>> = o.steps.iter().map(|s| s.observed_status).collect();
    assert_eq!(
        observed,
        [
            Some(200),
            Some(200),
            Some(200),
            Some(200),
            Some(204),
            Some(404)
        ]
    );
    assert_eq!(
        o.steps[1].observed_body_bytes,
        Some(1 << 20),
        "the GET read the whole 1 MiB"
    );
    assert_eq!(o.record.assertions.len(), 6);
    assert!(o.record.assertions.iter().all(|a| a.passed));
    assert!(
        b.double.objects.lock().unwrap().is_empty(),
        "the delete step removed the object"
    );
    let log = b.double.log.lock().unwrap().clone();
    assert!(
        log.iter()
            .any(|l| l == "GET /scen?list-type=2&prefix=scenarios%2Fs3%2Fput-get-head-delete%2F"),
        "{log:?}"
    );
    assert!(
        o.cleanup.is_empty(),
        "a Pass that deleted its key cleans nothing: {:?}",
        o.cleanup
    );
    assert!(raw_cleanup(&o).is_empty());
    assert!(
        !log.iter().skip(6).any(|l| l.starts_with("DELETE")),
        "no cleanup DELETE: {log:?}"
    );
    let (v, verdict) = validated(&o, "pass");
    assert!(verdict.no_data_reasons.is_empty());
    assert_eq!(v["fixtures"][0]["id"], "scenario:s3/put-get-head-delete");
    assert_eq!(v["fixtures"][0]["seed"], "20261109");
    assert_eq!(v["purpose"], "qualification");
    assert_eq!(v["qualifies"][0], "WP-D1-09");
    assert_eq!(v["health_pre"][0]["name"], "s3-endpoint-reachable");
}

#[test]
fn a_get_body_mismatch_is_a_product_failure_naming_the_step() {
    let b = bed(Faults {
        flip_get: true,
        ..Faults::default()
    });
    let o = b.rt.block_on(run::run(&shipped(), &b.ep, &opts()));
    assert_eq!(o.record.outcome, Outcome::ProductFailure);
    let d = o.deciding_step().unwrap();
    assert_eq!((d.step, d.op, d.result), (2, "get", StepResult::Mismatch));
    assert_eq!(
        d.observed_status,
        Some(200),
        "the status was right; the bytes were not"
    );
    assert_eq!(
        results(&o)[2..],
        [StepResult::NotRun; 4],
        "no step runs after the failed one"
    );
    let failed: Vec<&str> = o
        .record
        .assertions
        .iter()
        .filter(|a| !a.passed)
        .map(|a| a.id.as_str())
        .collect();
    assert_eq!(failed, ["step-2-get"]);
    // the run stopped before its delete step: the cleanup removed the object
    assert_eq!(raw_cleanup(&o).len(), 1);
    assert_eq!(raw_cleanup(&o)[0]["deleted"], true);
    assert!(b.double.objects.lock().unwrap().is_empty());
    validated(&o, "mismatch");
}

#[test]
fn an_unreachable_endpoint_is_no_data_with_no_step_run() {
    let mut b = bed(Faults::default());
    // a port nothing listens on: bound, then released
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    b.ep.addr = closed.local_addr().unwrap();
    drop(closed);
    let o = b.rt.block_on(run::run(&shipped(), &b.ep, &opts()));
    assert_eq!(o.record.outcome, Outcome::NoData);
    assert!(matches!(
        o.record.health_pre[0].result,
        ProbeResult::Unreachable { .. }
    ));
    assert_eq!(results(&o), [StepResult::NotRun; 6]);
    assert!(o.record.assertions.is_empty());
    assert!(
        b.double.log.lock().unwrap().is_empty(),
        "no request was sent"
    );
    assert!(
        o.cleanup.is_empty(),
        "nothing was put, so nothing is cleaned"
    );
    let (_, verdict) = validated(&o, "unreachable");
    assert!(
        verdict
            .no_data_reasons
            .iter()
            .any(|r| r.contains("pre-run probe s3-endpoint-reachable")),
        "{:?}",
        verdict.no_data_reasons
    );
}

#[test]
fn a_501_is_unsupported() {
    let b = bed(Faults {
        not_implemented: &["HEAD"],
        ..Faults::default()
    });
    let o = b.rt.block_on(run::run(&shipped(), &b.ep, &opts()));
    assert_eq!(o.record.outcome, Outcome::Unsupported);
    assert_eq!(
        results(&o),
        [
            StepResult::AsExpected,
            StepResult::AsExpected,
            StepResult::Unsupported,
            StepResult::NotRun,
            StepResult::NotRun,
            StepResult::NotRun
        ]
    );
    assert_eq!(o.deciding_step().unwrap().observed_status, Some(501));
    assert!(
        o.record.assertions.iter().all(|a| a.passed),
        "Unsupported carries no failed assertion"
    );
    assert_eq!(o.record.assertions.len(), 2);
    validated(&o, "unsupported");
}

#[test]
fn an_unsupported_head_deletes_the_object_in_cleanup() {
    let b = bed(Faults {
        not_implemented: &["HEAD"],
        ..Faults::default()
    });
    let o = b.rt.block_on(run::run(&shipped(), &b.ep, &opts()));
    assert_eq!(o.record.outcome, Outcome::Unsupported);
    assert_eq!(
        o.cleanup,
        [CleanupReport {
            key: OBJECT.into(),
            deleted: true,
            unverified: false,
            status: Some(204),
            detail: None
        }]
    );
    assert_eq!(o.left_behind().count(), 0);
    assert!(
        b.double.objects.lock().unwrap().is_empty(),
        "the cleanup DELETE removed the object"
    );
    let log = b.double.log.lock().unwrap().clone();
    assert_eq!(
        log.last().map(String::as_str),
        Some(format!("DELETE /scen/{OBJECT}").as_str()),
        "{log:?}"
    );
    let c = raw_cleanup(&o);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0]["key"], OBJECT);
    assert_eq!(c[0]["deleted"], true);
    assert_eq!(c[0]["status"], 204);
    // recorded, not judged: the record's assertions and outcome are the step's alone
    assert_eq!(o.record.assertions.len(), 2);
    validated(&o, "cleanup-ok");
}

#[test]
fn a_refused_cleanup_delete_is_recorded_not_deleted_and_changes_no_outcome() {
    let b = bed(Faults {
        not_implemented: &["HEAD", "DELETE"],
        ..Faults::default()
    });
    let o = b.rt.block_on(run::run(&shipped(), &b.ep, &opts()));
    assert_eq!(
        o.record.outcome,
        Outcome::Unsupported,
        "a failed cleanup never changes the outcome"
    );
    assert_eq!(o.cleanup.len(), 1);
    assert_eq!(
        (
            o.cleanup[0].key.as_str(),
            o.cleanup[0].deleted,
            o.cleanup[0].status
        ),
        (OBJECT, false, Some(501))
    );
    assert_eq!(o.left_behind().count(), 1);
    assert!(
        b.double.objects.lock().unwrap().contains_key(OBJECT),
        "the double refused the DELETE, so the object is still there"
    );
    let c = raw_cleanup(&o);
    assert_eq!(c[0]["key"], OBJECT);
    assert_eq!(c[0]["deleted"], false);
    assert_eq!(c[0]["status"], 501);
    assert!(o.record.assertions.iter().all(|a| a.passed));
    validated(&o, "cleanup-refused");
}

#[test]
fn a_step_timeout_still_cleans_up() {
    let b = bed(Faults {
        hang: Some("HEAD"),
        ..Faults::default()
    });
    let o = b.rt.block_on(run::run(
        &shipped(),
        &b.ep,
        &Options {
            step_timeout: Duration::from_secs(2),
            ..opts()
        },
    ));
    assert_eq!(o.record.outcome, Outcome::ProductFailure);
    let d = o.deciding_step().unwrap();
    assert_eq!((d.step, d.result), (3, StepResult::Broken));
    assert_eq!(o.cleanup.len(), 1);
    assert!(o.cleanup[0].deleted, "{:?}", o.cleanup);
    assert!(b.double.objects.lock().unwrap().is_empty());
    validated(&o, "cleanup-timeout");
}

/// XO-raised HIGH on #1554: a run never deletes an object it did not write. A pre-existing object at the scenario's
/// key (another run's, or a leftover) survives a PUT the endpoint refused with a definite 4xx: no cleanup entry and no
/// DELETE is sent.
#[test]
fn a_4xx_put_never_deletes_a_pre_existing_object() {
    let b = bed(Faults {
        fail_put: Some("403 Forbidden"),
        ..Faults::default()
    });
    b.double
        .objects
        .lock()
        .unwrap()
        .insert(OBJECT.into(), b"someone else's".to_vec());
    let o = b.rt.block_on(run::run(&shipped(), &b.ep, &opts()));
    assert_eq!(o.record.outcome, Outcome::ProductFailure);
    let d = o.deciding_step().unwrap();
    assert_eq!((d.step, d.observed_status), (1, Some(403)));
    assert!(o.cleanup.is_empty(), "{:?}", o.cleanup);
    assert_eq!(raw_cleanup(&o), Vec::<serde_json::Value>::new());
    assert_eq!(
        b.double
            .objects
            .lock()
            .unwrap()
            .get(OBJECT)
            .map(Vec::as_slice),
        Some(&b"someone else's"[..]),
        "the pre-existing object survives"
    );
    let log = b.double.log.lock().unwrap().clone();
    assert!(!log.iter().any(|l| l.starts_with("DELETE")), "{log:?}");
    validated(&o, "cleanup-4xx-put");
}

/// An ambiguous PUT (5xx) is recorded as left, unverified, and never deleted: an object at that key may not be this
/// run's. The outcome is decided by the step, never by cleanup.
#[test]
fn an_ambiguous_put_is_left_unverified_and_never_deleted() {
    let b = bed(Faults {
        fail_put: Some("503 Service Unavailable"),
        ..Faults::default()
    });
    b.double
        .objects
        .lock()
        .unwrap()
        .insert(OBJECT.into(), b"someone else's".to_vec());
    let o = b.rt.block_on(run::run(&shipped(), &b.ep, &opts()));
    assert_eq!(o.record.outcome, Outcome::ProductFailure);
    assert_eq!(o.cleanup.len(), 1, "{:?}", o.cleanup);
    let c = &o.cleanup[0];
    assert_eq!(
        (c.key.as_str(), c.deleted, c.unverified, c.status),
        (OBJECT, false, true, None)
    );
    assert!(
        c.detail
            .as_deref()
            .unwrap_or("")
            .starts_with("left, unverified")
    );
    assert_eq!(o.left_behind().count(), 1);
    assert!(b.double.objects.lock().unwrap().contains_key(OBJECT));
    let log = b.double.log.lock().unwrap().clone();
    assert!(!log.iter().any(|l| l.starts_with("DELETE")), "{log:?}");
    let raw = raw_cleanup(&o);
    assert_eq!(raw[0]["unverified"], true);
    assert_eq!(raw[0]["deleted"], false);
    validated(&o, "cleanup-ambiguous-put");
}

#[test]
fn a_pass_run_records_no_cleanup_entries() {
    let b = bed(Faults::default());
    let o = b.rt.block_on(run::run(&shipped(), &b.ep, &opts()));
    assert_eq!(o.record.outcome, Outcome::Pass);
    assert!(o.cleanup.is_empty());
    assert_eq!(raw_cleanup(&o), Vec::<serde_json::Value>::new());
    let deletes = b
        .double
        .log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("DELETE"))
        .count();
    assert_eq!(deletes, 1, "the delete step only, no cleanup DELETE");
    validated(&o, "cleanup-none");
}

#[test]
fn the_cli_writes_the_record_and_never_prints_the_secret() {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let b = bed(Faults::default());
    let dir = scratch("cli");
    std::fs::create_dir_all(&dir).unwrap();
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, pem("CERTIFICATE", &b.ca)).unwrap();
    let creds = dir.join("creds");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&creds)
        .unwrap()
        .write_all(format!("access_key_id={ACCESS_KEY}\nsecret_access_key={SECRET}\n").as_bytes())
        .unwrap();
    let out = dir.join("out");
    let cli = |extra: &[&str]| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_nv-stx-scenarios"));
        c.args(["scenario", "run", SHIPPED, "--endpoint"])
            .arg(b.ep.addr.to_string())
            .args(["--host", "localhost", "--ca"])
            .arg(&ca)
            .arg("--creds")
            .arg(&creds)
            .args([
                "--bucket",
                "scen",
                "--level",
                "unit",
                "--source-revision",
                REVISION,
                "--out",
            ])
            .arg(&out)
            .args(extra);
        c.output().unwrap()
    };
    let o = cli(&["--dev-limitation", "single-card"]);
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("scenario s3/put-get-head-delete: Pass; record"),
        "{stdout}"
    );
    assert!(!stdout.contains(SECRET) && !stderr.contains(SECRET));
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join(run::RECORD_FILE)).unwrap()).unwrap();
    assert!(evidence::validate(&evidence::parse(&v).unwrap()).is_valid());
    assert_eq!(v["dev_limitations"][0], "single-card");
    // DENY: an unregistered limitation, and a credentials file others can read, are usage errors; nothing runs
    let o = cli(&["--dev-limitation", "fast-card"]);
    assert_eq!(o.status.code(), Some(2));
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o644)).unwrap();
    let o = cli(&[]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("wider than 0600"));
    let _ = std::fs::remove_dir_all(&dir);
}
