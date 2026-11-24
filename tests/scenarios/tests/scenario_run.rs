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
    self, ActorEndpoint, CleanupReport, Endpoint, Options, RunOutput, StepResult,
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
    pki_for(&["localhost"])
}

/// A CA and a leaf for `names` it signed: (CA DER, server chain, server key).
fn pki_for(
    names: &[&str],
) -> (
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
    let leaf = CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())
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
    /// Store every PUT's body, then answer it with this status line (committed, the answer lost).
    fail_put_after_commit: Option<&'static str>,
    /// With `fail_put_after_commit`: store only the body's first half (a partial object).
    truncate_put: bool,
    /// Two-host double: serve a tenant's credential on another tenant's host (the namespace binding is not checked),
    /// as if the credential confirmed the endpoint's namespace (a leaking double).
    cross_binding_accepted: bool,
    /// Two-host double: refuse a credential on another tenant's host with this status line and S3 code instead of
    /// `403 InvalidAccessKeyId` (main's lb: a key of another namespace is an unknown key, CT-S3-50).
    cross_binding_refusal: Option<(&'static str, &'static str)>,
    /// Two-host double: every host shares one object store (a leaking double).
    shared_namespace: bool,
    /// A required put gate (S3.3): a PUT without the user metadata `x-amz-meta-<this>` is refused `403 AccessDenied`
    /// with `x-nv-stx-error-code: EXT_HOOK_DENIED` and stores nothing, as the required CP-007 `put.admit` binding does.
    require_meta: Option<&'static str>,
    /// The in-flight double (S5.10): a fake fault controller's directory. Its `state` file reading `stopped` means
    /// the service behind the double is down: a PUT body that crossed the stop is dropped with no answer (its bytes
    /// read while up are recorded in `put_progress`), and a GET of an object while `stall-get` exists (removed on
    /// use) sends half the body, waits for the stop, then drops the connection.
    ctl_dir: Option<&'static str>,
    /// S5.11, two-host double: answer a presigned request with this `<Message>` instead of the registered one.
    presigned_message: Option<&'static str>,
    /// S5.11, two-host double: serve a request in its SNI's namespace whatever its Host names (a leaking double).
    host_unchecked: bool,
    /// S5.11, two-host double: open a continuation token of any namespace (a leaking double).
    token_any_namespace: bool,
    /// S5.11, two-host double: admit this many bytes over a bucket's ceiling (a leaking double).
    quota_slack: u64,
    /// S5.11, two-host double: refuse every writer-lock acquire on this host `403 AccessDenied` (a failing allow).
    refuse_acquire_on: Option<&'static str>,
}

/// S5.11: the two-host double's writer locks, limits and token counter (`s511_decide`).
#[derive(Default)]
struct S511State {
    /// Namespace (`<host>/`) -> (limits generation, `logical_total_bytes` ceiling).
    limits: BTreeMap<String, (u64, Option<u64>)>,
    /// Namespaced key -> its lock token.
    locks: BTreeMap<String, String>,
    next: u64,
}

struct Double {
    /// S5.11 (`s511_decide`).
    s511: Mutex<S511State>,
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    faults: Faults,
    tls: Arc<rustls::ServerConfig>,
    /// Every request line served, in order.
    log: Mutex<Vec<String>>,
    /// Every request head served, in order, its headers as received.
    heads: Mutex<Vec<http1::RequestHead>>,
    /// The in-flight double's PUTs: (key, body bytes read while the service was up, body bytes read in all).
    put_progress: Mutex<Vec<(String, u64, u64)>>,
    /// Two-host double: host (the namespace's endpoint name) -> the access key bound to its namespace. Empty: the
    /// single-namespace double. Non-empty: each host is its own namespace, its objects keyed `<host>/<key>`.
    tenants: BTreeMap<String, String>,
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

// S5.11: the registered <Message> templates main renders for these refusals (schemas/errors/*.v1.toml)
const MSG_PRESIGNED: &str = "Presigned URL authentication is not implemented.";
const MSG_UNSIGNED: &str = "An x-nv-stx header is present but not signed.";
const MSG_MISDIRECTED: &str = "The request was sent on a connection bound to a different endpoint.";
const MSG_TOKEN: &str = "The continuation token is invalid.";
const MSG_LOCK_TOKEN: &str = "The lock token is not valid.";
const MSG_QUOTA: &str = "The request would exceed a configured quota.";
const MSG_DIMENSION: &str = "This limit dimension is not enforced here.";
const MSG_REVISION: &str = "The expected revision does not match.";
const MSG_NOT_FOUND: &str = "The resource does not exist.";

/// An S3 error document with `code` and `message`.
fn s3_refusal(code: &str, message: &str) -> Vec<u8> {
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{code}</Code><Message>{message}</Message></Error>")
        .into_bytes()
}

/// An answer: (status line, extra headers, body).
type Reply = (&'static str, Vec<(String, String)>, Vec<u8>);

/// S5.11, the two-host double's model of what main answers (each namespace `ns` = `<host>/`, `key` namespaced):
/// PutBucketLimits (an unenforced dimension 501 before the If-Match generation, then 412 on another generation), the
/// writer-lock operations (a token is its namespace's lock of that key, else 400 LK_TOKEN_INVALID), a PUT carrying a
/// token or under a ceiling (`logical_total_bytes`, checked and stored under one lock, so a race admits what fits),
/// and a paged LIST (a token opens only in its own namespace, else 400 MD_TOKEN_INVALID). `None`: not one of these.
fn s511_decide(
    d: &Double,
    req: &http1::RequestHead,
    query: &str,
    ns: &str,
    key: Option<&str>,
    body: &[u8],
) -> Option<Reply> {
    let refuse = |status: &'static str, code: &str, message: &str| {
        Some((status, Vec::new(), s3_refusal(code, message)))
    };
    let token = http1::header(&req.headers, "x-nv-stx-lock-token");
    let mut st = d.s511.lock().unwrap();
    match (req.method.as_str(), key) {
        ("PUT", None) if query == "x-nv-stx-limits" => {
            let doc: serde_json::Value = serde_json::from_slice(body).ok()?;
            let (generation, ceiling) = st.limits.get(ns).copied().unwrap_or((0, None));
            let set = doc["set"].as_array().cloned().unwrap_or_default();
            if set.iter().any(|s| s["dimension"] != "logical_total_bytes") {
                return refuse("501 Not Implemented", "NotImplemented", MSG_DIMENSION);
            }
            if http1::header(&req.headers, "if-match") != Some(&format!("\"lim-{generation}\"")) {
                return refuse(
                    "412 Precondition Failed",
                    "PreconditionFailed",
                    MSG_REVISION,
                );
            }
            let mut ceiling = ceiling;
            for s in &set {
                ceiling = s["ceiling"]["value"].as_str().and_then(|v| v.parse().ok());
            }
            if doc["unset"]
                .as_array()
                .is_some_and(|u| u.iter().any(|n| n == "logical_total_bytes"))
            {
                ceiling = None;
            }
            st.limits.insert(ns.to_owned(), (generation + 1, ceiling));
            let etag = format!("\"lim-{}\"", generation + 1);
            Some(("200 OK", vec![("etag".into(), etag)], Vec::new()))
        }
        ("POST", Some(k)) if query.starts_with("x-nv-stx-lock-") => {
            if query == "x-nv-stx-lock-acquire" {
                if d.faults
                    .refuse_acquire_on
                    .is_some_and(|h| ns == format!("{h}/"))
                {
                    return refuse("403 Forbidden", "AccessDenied", "Access Denied");
                }
                st.next += 1;
                let t = format!("lt.{ns}{}", st.next);
                st.locks.insert(k.to_owned(), t.clone());
                let doc = format!(
                    "<WriterLockResult><LockToken>{t}</LockToken><FencingCounter>{}</FencingCounter></WriterLockResult>",
                    st.next
                );
                return Some(("200 OK", Vec::new(), doc.into_bytes()));
            }
            if token.is_none() || st.locks.get(k).map(String::as_str) != token {
                return refuse("400 Bad Request", "InvalidArgument", MSG_LOCK_TOKEN);
            }
            if query == "x-nv-stx-lock-release" {
                st.locks.remove(k);
            }
            Some(("200 OK", Vec::new(), b"<WriterLockResult/>".to_vec()))
        }
        ("PUT", Some(k)) if token.is_some() || st.limits.get(ns).is_some_and(|l| l.1.is_some()) => {
            if token.is_some() && st.locks.get(k).map(String::as_str) != token {
                return refuse("400 Bad Request", "InvalidArgument", MSG_LOCK_TOKEN);
            }
            let mut objects = d.objects.lock().unwrap();
            if let Some((_, Some(ceiling))) = st.limits.get(ns) {
                let used: u64 = objects
                    .iter()
                    .filter(|(o, _)| o.starts_with(ns) && o.as_str() != k)
                    .map(|(_, v)| v.len() as u64)
                    .sum();
                if used + body.len() as u64 > ceiling + d.faults.quota_slack {
                    return refuse("403 Forbidden", "QuotaExceeded", MSG_QUOTA);
                }
            }
            objects.insert(k.to_owned(), body.to_vec());
            Some(("200 OK", vec![("etag".into(), "\"e\"".into())], Vec::new()))
        }
        ("GET", None) if query.contains("max-keys=") || query.contains("continuation-token=") => {
            let param = |n: &str| query.split('&').find_map(|p| p.strip_prefix(n));
            let prefix = format!("{ns}{}", param("prefix=").unwrap_or("").replace("%2F", "/"));
            let max: usize = param("max-keys=")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1000);
            let own = format!("ct.{}.", ns.trim_end_matches('/'));
            let start = match param("continuation-token=") {
                None => 0,
                Some(t) => match t.strip_prefix(own.as_str()).and_then(|o| o.parse().ok()) {
                    Some(o) => o,
                    None if d.faults.token_any_namespace && t.starts_with("ct.") => t
                        .rsplit('.')
                        .next()
                        .and_then(|o| o.parse().ok())
                        .unwrap_or(0),
                    None => return refuse("400 Bad Request", "InvalidArgument", MSG_TOKEN),
                },
            };
            let keys: Vec<String> = d
                .objects
                .lock()
                .unwrap()
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .map(|k| k[ns.len()..].to_owned())
                .collect();
            let page: String = keys
                .iter()
                .skip(start)
                .take(max)
                .map(|k| format!("<Contents><Key>{k}</Key></Contents>"))
                .collect();
            let next = if start + max < keys.len() {
                format!(
                    "<NextContinuationToken>{own}{}</NextContinuationToken>",
                    start + max
                )
            } else {
                String::new()
            };
            let doc = format!(
                "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{next}{page}</ListBucketResult>"
            );
            Some(("200 OK", Vec::new(), doc.into_bytes()))
        }
        _ => None,
    }
}

/// The in-flight double's service is down: its fake controller's state reads `stopped`.
fn service_down(d: &Double) -> bool {
    d.faults.ctl_dir.is_some_and(|dir| {
        std::fs::read_to_string(Path::new(dir).join("state")).is_ok_and(|s| s.trim() == "stopped")
    })
}

async fn conn<S: AsyncRead + AsyncWrite + Unpin>(
    mut c: BufStream<S>,
    d: &Double,
    sni: Option<String>,
) -> std::io::Result<()> {
    while let Some(raw) = http1::read_head(&mut c).await? {
        let req = http1::parse_request(&raw)?;
        d.log
            .lock()
            .unwrap()
            .push(format!("{} {}", req.method, req.target));
        d.heads.lock().unwrap().push(req.clone());
        let mut body = Vec::new();
        let fr = http1::framing(&req.headers, false)?;
        // the in-flight double: the body bytes read while the service was up, and whether the stop crossed the body
        let (mut up_bytes, mut crossed) = (0u64, false);
        http1::read_body(&mut c, fr, 8 << 20, |b| {
            body.extend_from_slice(b);
            if d.faults.ctl_dir.is_some() && !crossed {
                if service_down(d) {
                    crossed = true;
                } else {
                    up_bytes += b.len() as u64;
                }
            }
        })
        .await?;
        if req.method == "PUT" && d.faults.ctl_dir.is_some() {
            d.put_progress
                .lock()
                .unwrap()
                .push((req.target.clone(), up_bytes, body.len() as u64));
            if crossed {
                // the service died under the body: the connection goes with it, unanswered
                return Ok(());
            }
        }
        let access_key = http1::header(&req.headers, "authorization")
            .and_then(|a| a.strip_prefix("AWS4-HMAC-SHA256 Credential="))
            .and_then(|a| a.split_once('/'))
            .map(|(k, _)| k.to_owned());
        let dated = http1::header(&req.headers, "x-amz-date").is_some();
        let signed = if d.tenants.is_empty() {
            access_key.as_deref() == Some(ACCESS_KEY) && dated
        } else {
            access_key
                .as_deref()
                .is_some_and(|k| d.tenants.values().any(|t| t == k))
                && dated
        };
        let (path, query) = req
            .target
            .split_once('?')
            .unwrap_or((req.target.as_str(), ""));
        let key = path.splitn(3, '/').nth(2).map(str::to_owned);
        // S5.11, two-host double, as main's CP-021 answers before any lookup: presigned query authentication is 501
        // S3_PRESIGNED_NOT_IMPLEMENTED (SEAM-07 INV-S3-22), an x-nv-stx-* header outside SignedHeaders 400
        // S3_AUTHORITY_HEADER_UNSIGNED (INV-S3-25)
        if !d.tenants.is_empty() {
            if query.contains("X-Amz-Signature=") {
                let m = d.faults.presigned_message.unwrap_or(MSG_PRESIGNED);
                let e = s3_refusal("NotImplemented", m);
                respond(&mut c, "501 Not Implemented", e.len(), &e).await?;
                continue;
            }
            let signed_names = http1::header(&req.headers, "authorization")
                .and_then(|a| a.split_once("SignedHeaders="))
                .and_then(|(_, r)| r.split(',').next())
                .unwrap_or("")
                .to_owned();
            if req.headers.iter().any(|(k, _)| {
                let k = k.to_ascii_lowercase();
                k.starts_with("x-nv-stx-") && !signed_names.split(';').any(|n| n == k)
            }) {
                let e = s3_refusal("InvalidRequest", MSG_UNSIGNED);
                respond(&mut c, "400 Bad Request", e.len(), &e).await?;
                continue;
            }
        }
        if !signed {
            let e = s3_error("AccessDenied");
            respond(&mut c, "403 Forbidden", e.len(), &e).await?;
            continue;
        }
        // two-host double: the namespace is the host's (SNI == Host), confirmed by the credential (SEAM-07 §3.5)
        let mut ns = String::new();
        if !d.tenants.is_empty() {
            let host = match (d.faults.host_unchecked, &sni) {
                (true, Some(s)) => s.clone(),
                _ => http1::header(&req.headers, "host").unwrap_or("").to_owned(),
            };
            let Some(bound) = d
                .tenants
                .get(&host)
                .filter(|_| sni.as_deref() == Some(host.as_str()))
            else {
                let e = s3_refusal("MisdirectedRequest", MSG_MISDIRECTED);
                respond(&mut c, "421 Misdirected Request", e.len(), &e).await?;
                continue;
            };
            if access_key.as_deref() != Some(bound.as_str()) && !d.faults.cross_binding_accepted {
                let (status, code) = d
                    .faults
                    .cross_binding_refusal
                    .unwrap_or(("403 Forbidden", "InvalidAccessKeyId"));
                let e = s3_error(code);
                respond(&mut c, status, e.len(), &e).await?;
                continue;
            }
            if !d.faults.shared_namespace {
                ns = format!("{host}/");
            }
        }
        let key = key.map(|k| format!("{ns}{k}"));
        if !d.tenants.is_empty()
            && let Some((status, headers, b)) =
                s511_decide(d, &req, query, &ns, key.as_deref(), &body)
        {
            let mut h = headers;
            h.push(("content-length".into(), b.len().to_string()));
            http1::write_head(&mut c, &format!("HTTP/1.1 {status}"), &h).await?;
            c.write_all(&b).await?;
            c.flush().await?;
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
        // committed, then the answer is lost (the XO's item 4 (iii)): stored, answered with this status
        if let (Some(status), "PUT", Some(k)) = (
            d.faults.fail_put_after_commit,
            req.method.as_str(),
            key.as_ref(),
        ) {
            let mut stored = body.clone();
            if d.faults.truncate_put {
                stored.truncate(stored.len() / 2);
            }
            d.objects.lock().unwrap().insert(k.clone(), stored);
            let e = s3_error("InternalError");
            respond(&mut c, status, e.len(), &e).await?;
            continue;
        }
        if let (Some(m), "PUT") = (d.faults.require_meta, req.method.as_str())
            && http1::header(&req.headers, &format!("x-amz-meta-{m}")).is_none()
        {
            let e = s3_error("AccessDenied");
            http1::write_head(
                &mut c,
                "HTTP/1.1 403 Forbidden",
                &[
                    ("x-nv-stx-error-code".into(), "EXT_HOOK_DENIED".into()),
                    ("content-length".into(), e.len().to_string()),
                ],
            )
            .await?;
            c.write_all(&e).await?;
            c.flush().await?;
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
                if let Some(dir) = d.faults.ctl_dir
                    && std::fs::remove_file(Path::new(dir).join("stall-get")).is_ok()
                {
                    // half the body, then the service dies under it
                    let half = obj.len() / 2;
                    http1::write_head(
                        &mut c,
                        "HTTP/1.1 200 OK",
                        &[("content-length".into(), obj.len().to_string())],
                    )
                    .await?;
                    c.write_all(&obj[..half]).await?;
                    c.flush().await?;
                    for _ in 0..1000 {
                        if service_down(d) {
                            return Ok(());
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    c.write_all(&obj[half..]).await?;
                    c.flush().await?;
                    continue;
                }
                respond(&mut c, "200 OK", obj.len(), &obj).await?;
            }
            ("HEAD", Some(_), Some(obj)) => respond(&mut c, "200 OK", obj.len(), b"").await?,
            ("GET", Some(_), None) => {
                let e = s3_refusal("NoSuchKey", MSG_NOT_FOUND);
                respond(&mut c, "404 Not Found", e.len(), &e).await?;
            }
            ("HEAD", Some(_), None) => respond(&mut c, "404 Not Found", 0, b"").await?,
            ("DELETE", Some(k), _) => {
                d.objects.lock().unwrap().remove(&k);
                respond(&mut c, "204 No Content", 0, b"").await?;
            }
            ("GET", None, _) if query.contains("list-type=2") => {
                let prefix = format!(
                    "{ns}{}",
                    query
                        .split('&')
                        .find_map(|p| p.strip_prefix("prefix="))
                        .unwrap_or("")
                        .replace("%2F", "/")
                );
                let keys: String = d
                    .objects
                    .lock()
                    .unwrap()
                    .keys()
                    .filter(|k| k.starts_with(&prefix))
                    .map(|k| format!("<Contents><Key>{}</Key></Contents>", &k[ns.len()..]))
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
    let (ca, chain, key) = pki();
    serve(faults, ca, chain, key, BTreeMap::new())
}

/// Starts the double on a loopback port; the returned endpoint is the single-namespace one (`localhost`).
fn serve(
    faults: Faults,
    ca: CertificateDer<'static>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    tenants: BTreeMap<String, String>,
) -> Bed {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let double = Arc::new(Double {
        s511: Mutex::new(S511State::default()),
        objects: Mutex::new(BTreeMap::new()),
        faults,
        tls: tls::server(chain, key).unwrap(),
        log: Mutex::new(Vec::new()),
        heads: Mutex::new(Vec::new()),
        put_progress: Mutex::new(Vec::new()),
        tenants,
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
                    let sni = t.get_ref().1.server_name().map(str::to_owned);
                    let _ = conn(BufStream::new(t), &d, sni).await;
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
        creds_file: None,
    };
    Bed { rt, ep, double, ca }
}

fn opts() -> Options {
    Options {
        level: Level::Unit,
        target: None,
        source_revision: REVISION.into(),
        dev_limitations: Vec::new(),
        step_timeout: Duration::from_secs(20),
        vars: BTreeMap::new(),
        mgmt: Vec::new(),
        host_probes: None,
        fault_controller: None,
        dry_run_faults: false,
        nvstxctl: None,
        nvstxctl_args: Vec::new(),
        ca_file: None,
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

/// WP-D3-01 task 5: a [`run::HostProbes`] whose `n`-th pass (0 before, 1 after) is unhealthy when `bad[n]`; each pass
/// records the two standard probes a card run needs most, the thermal guard and the clock offset.
fn host_probes(bad: [bool; 2]) -> run::HostProbes {
    let pass = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    run::HostProbes(Arc::new(move || {
        let n = pass.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let unhealthy = bad.get(n).copied().unwrap_or(true);
        Box::pin(async move {
            let thermal = if unhealthy {
                ProbeResult::Unhealthy {
                    reason: "card-guard: critical temperature".into(),
                }
            } else {
                ProbeResult::Healthy {}
            };
            vec![
                evidence::ProbeRecord {
                    name: "thermal-guard".into(),
                    result: thermal,
                },
                evidence::ProbeRecord {
                    name: "clock-offset".into(),
                    result: ProbeResult::Healthy {},
                },
            ]
        })
    }))
}

/// WP-D3-01 task 5: `--probes` joins the standard probes to the scenario's own, before and after. ALLOW: healthy, the
/// run passes and both passes are recorded. DENY: unhealthy before, no step runs and nothing is sent; unhealthy only
/// after, the run is NoData although every step was as expected (SEAM-01 §3.20, INV-WS-24).
#[test]
fn standard_probes_before_and_after_decide_no_data() {
    let names = |v: &[evidence::ProbeRecord]| v.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
    let with = |bad| Options {
        host_probes: Some(host_probes(bad)),
        ..opts()
    };

    let b = bed(Faults::default());
    let o =
        b.rt.block_on(run::run(&shipped(), &b.ep, &with([false, false])));
    assert_eq!(o.record.outcome, Outcome::Pass, "{:?}", o.steps);
    let want = ["s3-endpoint-reachable", "thermal-guard", "clock-offset"];
    assert_eq!(names(&o.record.health_pre), want);
    assert_eq!(names(&o.record.health_post), want);
    validated(&o, "probes-healthy");

    let b = bed(Faults::default());
    let o =
        b.rt.block_on(run::run(&shipped(), &b.ep, &with([true, false])));
    assert_eq!(o.record.outcome, Outcome::NoData);
    assert_eq!(results(&o), [StepResult::NotRun; 6]);
    assert!(
        b.double.log.lock().unwrap().is_empty(),
        "no request was sent"
    );
    let (_, verdict) = validated(&o, "probes-pre");
    assert!(
        verdict
            .no_data_reasons
            .iter()
            .any(|r| r.contains("thermal-guard")),
        "{:?}",
        verdict.no_data_reasons
    );

    let b = bed(Faults::default());
    let o =
        b.rt.block_on(run::run(&shipped(), &b.ep, &with([false, true])));
    assert_eq!(o.record.outcome, Outcome::NoData);
    assert_eq!(results(&o), [StepResult::AsExpected; 6]);
    let (_, verdict) = validated(&o, "probes-post");
    assert!(
        verdict
            .no_data_reasons
            .iter()
            .any(|r| r.contains("thermal-guard")),
        "{:?}",
        verdict.no_data_reasons
    );
}

/// WP-D3-01 task 5: the CLI's hook from a `probes run` config. An empty config configures nothing, so every standard
/// probe is Unreachable (never Healthy) and nothing runs; a config that is not TOML is refused before any run.
#[test]
fn probes_config_hook_fails_closed() {
    let h = nv_stx_scenarios::probes::host_probes(String::new()).expect("an empty config is TOML");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let recs = rt.block_on((h.0)());
    assert_eq!(recs.len(), nv_stx_scenarios::probes::PROBE_NAMES.len());
    assert!(
        recs.iter()
            .all(|r| matches!(r.result, ProbeResult::Unreachable { .. })),
        "{recs:?}"
    );
    assert!(nv_stx_scenarios::probes::host_probes("[[[".into()).is_err());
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
            actor: None,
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

/// S1.21 EX-D0-09: `scenario run --level generic-host` on an EC2 bed. DENY: no `--instance-type`, and a cloud instance
/// type without `crash-consistency-only` (D35.4, run-host's words), exit 2 with no request sent and no record written.
/// ALLOW: with the label the run writes a generic-host record, its instance type in `target`, that the evidence
/// validator accepts (that a generic-host record never satisfies a card CT is `evidence::satisfies`', unchanged).
#[test]
fn the_cli_writes_a_generic_host_record_only_with_crash_consistency_only() {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let b = bed(Faults::default());
    let dir = scratch("cli-generic-host");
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
                "generic-host",
                "--host-class",
                "generic-x86_64-nvme",
                "--virtualization",
                "virtual",
                "--write-cache",
                "not-exposed",
                "--dev-limitation",
                "virtualized-host",
                "--source-revision",
                REVISION,
                "--out",
            ])
            .arg(&out)
            .args(extra);
        c.output().unwrap()
    };
    // DENY: no instance type stated
    let o = cli(&["--dev-limitation", "crash-consistency-only"]);
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("--level generic-host needs --instance-type"),
        "{stderr}"
    );
    // DENY: a cloud instance type without crash-consistency-only
    let o = cli(&["--instance-type", "i7ie.2xlarge"]);
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains(
            "plan lacks dev_limitation crash-consistency-only (D35.4: a cloud-instance record must carry it)"
        ),
        "{stderr}"
    );
    assert!(
        b.double.log.lock().unwrap().is_empty(),
        "a refused run sent no request"
    );
    assert!(!out.exists(), "a refused run wrote no record");
    // ALLOW
    let o = cli(&[
        "--instance-type",
        "i7ie.2xlarge",
        "--dev-limitation",
        "crash-consistency-only",
    ]);
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(0), "{stdout}{stderr}");
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join(run::RECORD_FILE)).unwrap()).unwrap();
    schema_check(&v);
    let r = evidence::parse(&v).unwrap();
    let verdict = evidence::validate(&r);
    assert!(verdict.is_valid(), "invalid record: {:?}", verdict.errors);
    assert_eq!(v["level"], "generic-host");
    assert_eq!(r.level, Level::GenericHost);
    assert_eq!(r.outcome, Outcome::Pass);
    let t = r.target.as_ref().unwrap();
    assert_eq!(t.instance_type.as_deref(), Some("i7ie.2xlarge"));
    assert_eq!(t.host_class.as_deref(), Some("generic-x86_64-nvme"));
    assert_eq!(t.virtualization.as_deref(), Some("virtual"));
    assert_eq!(t.write_cache.as_deref(), Some("not-exposed"));
    assert!(
        r.dev_limitations
            .iter()
            .any(|d| d == "crash-consistency-only")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// Two tenants x two namespaces (WP-D3-01 task 3; `s3/two-namespace-isolation`). The two-host double serves each
// tenant's namespace on its own name (SNI == Host) and binds each namespace to its tenant's access key; the leaking
// doubles break that on purpose. PRESERVE: the isolating double gives `Pass`. DENY: a shared store gives
// `ProductFailure` at a's own read; a credential served on the other namespace's endpoint gives `ProductFailure` with
// the cross-binding negative observed `ACCEPTED`; another refusal than the guard leaves the guard unproven (`NoData`).

const ISOLATION: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/s3/two-namespace-isolation/scenario.toml"
);
const HOST_A: &str = "a.s3.test";
const HOST_B: &str = "b.s3.test";
const KEY_A: &str = "AKIDTENANTA";
const KEY_B: &str = "AKIDTENANTB";
// throwaway fixture secrets, never used outside this test
const SECRET_A: &str = "tenant-a-throwaway-fixture-secret-000000";
const SECRET_B: &str = "tenant-b-throwaway-fixture-secret-000000";

/// The two-host bed and its two actors, both on one listener and the same bucket name.
fn bed2(faults: Faults) -> (Bed, Vec<ActorEndpoint>) {
    let (ca, chain, key) = pki_for(&[HOST_A, HOST_B]);
    let tenants = BTreeMap::from([
        (HOST_A.to_owned(), KEY_A.to_owned()),
        (HOST_B.to_owned(), KEY_B.to_owned()),
    ]);
    let b = serve(faults, ca, chain, key, tenants);
    let actor = |name: &str, host: &str, ak: &str, secret: &str| ActorEndpoint {
        name: name.to_owned(),
        endpoint: Endpoint {
            host: host.to_owned(),
            bucket: "shared".to_owned(),
            creds: Credentials::new(ak, secret),
            ..b.ep.clone()
        },
    };
    let actors = vec![
        actor("a", HOST_A, KEY_A, SECRET_A),
        actor("b", HOST_B, KEY_B, SECRET_B),
    ];
    (b, actors)
}

fn isolation() -> Scenario {
    Scenario::load(Path::new(ISOLATION)).unwrap()
}

fn no_tenant_secret(o: &RunOutput) {
    let text = String::from_utf8_lossy(&o.steps_raw).into_owned()
        + &serde_json::to_string(&o.record).unwrap();
    assert!(!text.contains(SECRET_A) && !text.contains(SECRET_B));
}

#[test]
fn two_namespaces_isolate_the_same_bucket_and_key() {
    let (b, actors) = bed2(Faults::default());
    let o =
        b.rt.block_on(run::run_actors(&isolation(), &actors, &opts()))
            .unwrap();
    assert_eq!(o.record.outcome, Outcome::Pass, "{:#?}", o.steps);
    assert_eq!(results(&o), [StepResult::AsExpected; 11]);
    let observed: Vec<Option<u16>> = o.steps.iter().map(|s| s.observed_status).collect();
    let want: [u16; 11] = [200, 200, 200, 200, 200, 403, 403, 204, 200, 404, 204];
    assert_eq!(observed, want.map(Some));
    assert!(o.record.assertions.iter().all(|a| a.passed));
    // id, paired positive, expected guard, observed guard
    let negatives: Vec<[Option<&str>; 4]> = o
        .record
        .assertions
        .iter()
        .filter(|a| a.polarity == evidence::Polarity::Negative)
        .map(|a| {
            [
                Some(a.id.as_str()),
                a.paired_positive.as_deref(),
                a.expected_guard.as_deref(),
                a.observed_guard.as_deref(),
            ]
        })
        .collect();
    assert_eq!(
        negatives,
        [
            [
                "a-cred-on-b",
                "a-own",
                "InvalidAccessKeyId",
                "InvalidAccessKeyId"
            ]
            .map(Some),
            [
                "b-cred-on-a",
                "b-own",
                "InvalidAccessKeyId",
                "InvalidAccessKeyId"
            ]
            .map(Some),
            ["b-after", "b-own", "NoSuchKey", "NoSuchKey"].map(Some),
        ]
    );
    // each actor's probe ran against its own endpoint
    let probes: Vec<&str> = o
        .record
        .health_pre
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(
        probes,
        ["s3-endpoint-reachable:a", "s3-endpoint-reachable:b"]
    );
    assert!(o.cleanup.is_empty(), "{:?}", o.cleanup);
    assert!(b.double.objects.lock().unwrap().is_empty());
    no_tenant_secret(&o);
    let (v, verdict) = validated(&o, "iso-pass");
    assert!(verdict.no_data_reasons.is_empty(), "{verdict:?}");
    assert_eq!(
        v["fixtures"][0]["id"],
        "scenario:s3/two-namespace-isolation"
    );
}

#[test]
fn a_shared_store_is_a_product_failure_at_the_own_read() {
    let (b, actors) = bed2(Faults {
        shared_namespace: true,
        ..Faults::default()
    });
    let o =
        b.rt.block_on(run::run_actors(&isolation(), &actors, &opts()))
            .unwrap();
    assert_eq!(o.record.outcome, Outcome::ProductFailure);
    let d = o.deciding_step().unwrap();
    // b's put replaced a's object: a reads b's bytes
    assert_eq!(
        (d.step, d.result, d.observed_status),
        (3, StepResult::Mismatch, Some(200))
    );
    let failed: Vec<&str> = o
        .record
        .assertions
        .iter()
        .filter(|a| !a.passed)
        .map(|a| a.id.as_str())
        .collect();
    assert_eq!(failed, ["a-own"]);
    // both actors' puts were left live; cleanup deleted each through its own endpoint
    let cleaned: Vec<(Option<&str>, bool)> = o
        .cleanup
        .iter()
        .map(|c| (c.actor.as_deref(), c.deleted))
        .collect();
    assert_eq!(cleaned, [(Some("a"), true), (Some("b"), true)]);
    no_tenant_secret(&o);
    validated(&o, "iso-shared");
}

#[test]
fn an_accepted_cross_binding_is_a_product_failure_observed_accepted() {
    let (b, actors) = bed2(Faults {
        cross_binding_accepted: true,
        ..Faults::default()
    });
    let o =
        b.rt.block_on(run::run_actors(&isolation(), &actors, &opts()))
            .unwrap();
    assert_eq!(o.record.outcome, Outcome::ProductFailure);
    let d = o.deciding_step().unwrap();
    assert_eq!((d.step, d.result), (6, StepResult::Mismatch));
    assert_eq!(d.observed_status, Some(200));
    assert_eq!(
        d.observed_body_bytes,
        Some(65536),
        "b's object was served to a's credential"
    );
    let neg = o
        .record
        .assertions
        .iter()
        .find(|a| a.id == "a-cred-on-b")
        .unwrap();
    assert_eq!(neg.polarity, evidence::Polarity::Negative);
    assert_eq!(
        neg.observed_guard.as_deref(),
        Some(evidence::OBSERVED_ACCEPTED)
    );
    assert_eq!(neg.expected_guard.as_deref(), Some("InvalidAccessKeyId"));
    assert_eq!(neg.paired_positive.as_deref(), Some("a-own"));
    assert_eq!(
        neg.pairing,
        Some(evidence::Pairing::DeniedVsPermittedSameFixture)
    );
    assert_eq!(
        neg.falsified_by,
        Some(evidence::Falsification::KnownInvalid)
    );
    assert!(!neg.passed);
    no_tenant_secret(&o);
    let (_, verdict) = validated(&o, "iso-accepted");
    assert!(
        verdict.no_data_reasons.is_empty(),
        "an accepted forbidden request is a product failure, never NO DATA: {verdict:?}"
    );
}

#[test]
fn another_refusal_than_the_guard_leaves_it_unproven() {
    let (b, actors) = bed2(Faults {
        cross_binding_refusal: Some(("404 Not Found", "NoSuchKey")),
        ..Faults::default()
    });
    let o =
        b.rt.block_on(run::run_actors(&isolation(), &actors, &opts()))
            .unwrap();
    assert_eq!(o.record.outcome, Outcome::NoData);
    let d = o.deciding_step().unwrap();
    assert_eq!((d.step, d.result), (6, StepResult::GuardUnproven));
    assert_eq!(d.observed_guard.as_deref(), Some("NoSuchKey"));
    let (_, verdict) = validated(&o, "iso-unproven");
    assert!(
        verdict
            .no_data_reasons
            .iter()
            .any(|r| r.contains("not by the expected guard InvalidAccessKeyId")),
        "{verdict:?}"
    );
}

#[test]
fn actor_bindings_must_be_the_declared_actors() {
    let (b, actors) = bed2(Faults::default());
    let sc = isolation();
    let refused = |bound: &[ActorEndpoint]| {
        b.rt.block_on(run::run_actors(&sc, bound, &opts()))
            .expect_err("refused")
    };
    assert!(refused(&actors[..1]).contains("not the scenario's declared actors"));
    let mut extra = actors.clone();
    extra.push(ActorEndpoint {
        name: "c".into(),
        ..actors[0].clone()
    });
    assert!(refused(&extra).contains("not the scenario's declared actors"));
    let twice = vec![actors[0].clone(), actors[0].clone()];
    assert!(refused(&twice).contains("bound twice"));
    let e =
        b.rt.block_on(run::run_actors(&shipped(), &actors, &opts()))
            .expect_err("refused");
    assert!(e.contains("declares no [[actor]]"), "{e}");
    assert!(b.double.log.lock().unwrap().is_empty(), "nothing was sent");
}

#[test]
fn the_cli_binds_actors_and_refuses_mixed_flags() {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let (b, actors) = bed2(Faults::default());
    let dir = scratch("cli-actors");
    std::fs::create_dir_all(&dir).unwrap();
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, pem("CERTIFICATE", &b.ca)).unwrap();
    let creds = |name: &str, ak: &str, secret: &str| {
        let p = dir.join(format!("creds-{name}"));
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .unwrap()
            .write_all(format!("access_key_id={ak}\nsecret_access_key={secret}\n").as_bytes())
            .unwrap();
        p
    };
    let (ca_a, ca_b) = (creds("a", KEY_A, SECRET_A), creds("b", KEY_B, SECRET_B));
    let addr = actors[0].endpoint.addr;
    let bind = |name: &str, host: &str, file: &Path| {
        format!("{name}={addr},{host},{},shared", file.display())
    };
    let cli = |out: &str, extra: &[String]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_nv-stx-scenarios"))
            .args(["scenario", "run", ISOLATION, "--ca"])
            .arg(&ca)
            .args(["--level", "unit", "--source-revision", REVISION, "--out"])
            .arg(dir.join(out))
            .args(extra)
            .output()
            .unwrap()
    };
    let both = [
        "--actor".to_owned(),
        bind("a", HOST_A, &ca_a),
        "--actor".to_owned(),
        bind("b", HOST_B, &ca_b),
    ];
    let o = cli("out", &both);
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("scenario s3/two-namespace-isolation: Pass; cells: pass 3, not-available 0, fail 0, no-data 0; record"),
        "{stdout}"
    );
    for s in [SECRET_A, SECRET_B] {
        assert!(!stdout.contains(s) && !stderr.contains(s));
    }
    // DENY: --actor mixed with a single-endpoint flag, one actor missing, an undeclared actor; nothing runs
    let mut mixed = both.to_vec();
    mixed.extend(["--bucket".to_owned(), "shared".to_owned()]);
    let o = cli("mixed", &mixed);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("do not mix"));
    let o = cli("one", &both[..2]);
    assert_eq!(o.status.code(), Some(2));
    let o = cli(
        "undeclared",
        &[
            both[0].clone(),
            both[1].clone(),
            "--actor".to_owned(),
            bind("c", HOST_B, &ca_b),
        ],
    );
    assert_eq!(o.status.code(), Some(2));
    let requests = b.double.log.lock().unwrap().len();
    assert_eq!(
        requests, 11,
        "only the passing run's 11 steps reached the double"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// Management steps (S2.9 part A; `op = "mgmt"`, `run.rs` module docs) against an in-process HTTPS management stub
// with its own test CA on loopback. The stub serves `/v1/tenants/<t>/plugin-installations[/<id>]` for the bearer
// token of tenant `t1` only, answers SEAM-20 problem documents, and can be broken on purpose: `501` for everything,
// another problem `code`, or a foreign tenant's route served (a leaking stub). PRESERVE: the intact stub gives `Pass`,
// a saved ID reused in later paths. DENY: the broken stubs give `ProductFailure` or `Unsupported`; an unfilled
// placeholder or a missing binding sends nothing and is `HarnessFailure`.

const MGMT_TOKEN: &str = "nvx1a_throwaway-scenario-mgmt-token-0000"; // a fixture token, never used outside this test

/// The one node identity of the stand-in agent.
#[derive(Debug)]
struct Node(Arc<rustls::sign::CertifiedKey>);

impl nv_stx_net::tls::NodeCertSource for Node {
    fn current(&self) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// The agent's own `agent.mgmt` server config (`nv_stx_net::tls::server_config(tls.mgmt)`, node identity): the stub
/// refuses a ClientHello without a management ALPN token (SEAM-12 INV-NET-38, alert `access_denied`) as the agent
/// does, so a management client that offers none fails here as it did on the card (17 Nov row 39).
fn agent_mgmt_tls(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Arc<rustls::ServerConfig> {
    use nv_stx_net::tls::{ServerIdentity, TlsPolicyId, server_config};
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
    let node = Node(Arc::new(rustls::sign::CertifiedKey::new(chain, signer)));
    Arc::new(server_config(TlsPolicyId::Mgmt, ServerIdentity::Node(Arc::new(node))).unwrap())
}
const PLUGIN: &str = "compress-zstd";
const MGMT_OBJECT: &str = "scenarios/mgt/plugin-installation/object-1";

/// A scenario of S3 and `mgmt` steps: an install whose ID is saved and reused, a guarded PATCH, a refused POST, a
/// negative foreign-tenant read and a delete.
const MGMT_SCENARIO: &str = r#"schema  = "nv-stx.scenario.v1"
code    = "mgt"
name    = "plugin-installation"
seed    = 20261114
purpose = "a plugin installation is created, read, patched under If-Match and deleted beside S3 steps"

[health]
probes = ["s3-endpoint-reachable"]

[[step]]
op   = "put"
key  = "scenarios/mgt/plugin-installation/object-1"
size = 1024

[[step]]
id              = "install"
op              = "mgmt"
method          = "POST"
path            = "/v1/tenants/{tenant}/plugin-installations"
body            = { plugin = "{plugin}", settings = { level = 3 } }
idempotency_key = "install-{plugin}"
expect          = { status = 201, json = { "/plugin" = "{plugin}" } }
save            = { installation = "/id" }

[[step]]
id     = "own"
op     = "mgmt"
method = "GET"
path   = "/v1/tenants/{tenant}/plugin-installations/{installation}"
expect = { status = 200, json = { "/id" = "{installation}", "/settings/level" = "3" } }
save   = { version = "/version" }

[[step]]
op       = "mgmt"
method   = "PATCH"
path     = "/v1/tenants/{tenant}/plugin-installations/{installation}"
if_match = '"{version}"'
body     = { settings = { level = 4 } }
expect   = { status = 200, json = { "/settings/level" = "4", "/version" = "2" } }

[[step]]
op     = "mgmt"
method = "POST"
path   = "/v1/tenants/{tenant}/plugin-installations"
body   = { settings = { level = 1 } }
expect = { status = 422, code = "validation_failed", pointer = "/plugin" }

[[step]]
id       = "foreign"
op       = "mgmt"
method   = "GET"
path     = "/v1/tenants/other/plugin-installations/{installation}"
expect   = { status = 403 }
negative = { paired_positive = "own", pairing = "denied-vs-permitted-same-fixture", guard = "permission_denied", falsified_by = "known-invalid" }

[[step]]
op     = "mgmt"
method = "DELETE"
path   = "/v1/tenants/{tenant}/plugin-installations/{installation}"
expect = { status = 204 }

[[step]]
op  = "delete"
key = "scenarios/mgt/plugin-installation/object-1"
"#;

#[derive(Debug, Clone, Copy, Default)]
struct MgmtFaults {
    /// Answer everything `501 feature_not_installed`.
    not_implemented: bool,
    /// Every problem document carries this `code` instead of its own.
    code_override: Option<&'static str>,
    /// Serve another tenant's route to `t1`'s token (a leaking stub).
    foreign_allowed: bool,
    /// S3.3's bind answers `"effective_state": <this>` (nv-stx's effective_state PR); `None` answers #2581's body
    /// without it.
    effective_state: Option<&'static str>,
    /// CP-001 P2 (the XO's item 4): `GET /v1/system/audit` holds three `mgt.config.applied` events (positions 1-3),
    /// two a page; from this audit request on (1-based, counting every request to the path) also a succeeded
    /// `dep.storage.relaunched` at position 4. `None`: never.
    audit_relaunch_at: Option<usize>,
    /// S3.11: the bind is refused 503 `plugin_missing` with this `detail_code` (storage's answer when the release is
    /// neither staged nor installed: `EXT_PROVIDER_MISSING`).
    bind_refused: Option<&'static str>,
}

/// One request the stub served.
#[derive(Debug, Clone)]
struct MgmtReq {
    method: String,
    target: String,
    idempotency_key: Option<String>,
    if_match: Option<String>,
    body: Option<serde_json::Value>,
}

struct MgmtStub {
    tls: Arc<rustls::ServerConfig>,
    faults: MgmtFaults,
    log: Mutex<Vec<MgmtReq>>,
    /// id -> (plugin, settings, version).
    installs: Mutex<BTreeMap<String, (String, serde_json::Value, u64)>>,
}

/// A SEAM-20 problem document with `code` and, when given, one field error at `pointer`.
fn problem(status: u16, code: &str, pointer: Option<&str>) -> (u16, Option<serde_json::Value>) {
    let mut p = serde_json::json!({
        "type": format!("urn:nv-stx:problem:{code}"), "title": "t", "status": status, "code": code,
        "detail": "d", "request_id": "rq_01jbx7q8m2a0n5v3k9t4c6h1pz", "retry": { "class": "no" }, "effect": "none",
    });
    if let Some(ptr) = pointer {
        p["field_errors"] = serde_json::json!([{
            "code": "MGT_FIELD_INVALID", "field_id": "plugin", "pointer": ptr, "schema_digest": "sha256:0",
            "constraint": "required", "correction": "name a plugin",
        }]);
    }
    (status, Some(p))
}

fn mgmt_route(d: &MgmtStub, q: &MgmtReq, bearer_ok: bool) -> (u16, Option<serde_json::Value>) {
    use serde_json::{Value, json};
    if !bearer_ok {
        return problem(401, "unauthenticated", None);
    }
    if d.faults.not_implemented {
        return problem(501, "feature_not_installed", None);
    }
    // SEAM-17 INV-MGT-02: §3.11 liveness (`nv_stx_mgmt_api::health`), for the tier-B example
    if (q.method.as_str(), q.target.as_str()) == ("GET", "/v1/health") {
        return (200, Some(json!({ "status": "pass" })));
    }
    // SEAM-17 INV-MGT-02: §3.11 readiness, for the management-only example `dep/agent-cycle-dry-run`
    if (q.method.as_str(), q.target.as_str()) == ("GET", "/v1/readiness") {
        return (200, Some(json!({ "management_ready": true })));
    }
    // CP-001 P2: the audit list (`nv_stx_mgmt_api::audit`'s view: items oldest first, `next_cursor`), two a page
    if q.method == "GET"
        && let Some(query) = q
            .target
            .strip_prefix("/v1/system/audit")
            .map(|r| r.trim_start_matches('?'))
    {
        let reads = d
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.target.starts_with("/v1/system/audit"))
            .count();
        let event = |p: u64, kind: &str| json!({ "position": p.to_string(), "kind": kind, "outcome": { "result": "succeeded" } });
        let mut all: Vec<Value> = (1..=3).map(|p| event(p, "mgt.config.applied")).collect();
        if d.faults.audit_relaunch_at.is_some_and(|at| reads >= at) {
            all.push(event(4, "dep.storage.relaunched"));
        }
        let after: u64 = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("cursor=p"))
            .and_then(|p| p.parse().ok())
            .unwrap_or(0);
        let rest: Vec<Value> = all
            .into_iter()
            .filter(|e| e["position"].as_str().unwrap().parse::<u64>().unwrap() > after)
            .collect();
        let page: Vec<Value> = rest.iter().take(2).cloned().collect();
        let next = (rest.len() > page.len())
            .then(|| format!("p{}", page.last().unwrap()["position"].as_str().unwrap()));
        return (200, Some(json!({ "items": page, "next_cursor": next })));
    }
    let parts: Vec<&str> = q.target.split('/').collect();
    // S3.3's bind (#2581 shape: no If-Match, an Idempotency-Key, an installation this stub made, `{"binding_id",
    // "generation":"1"}`, plus `effective_state` when the stub has one: nv-stx's effective_state PR)
    if let ["", "v1", "namespaces", _, "buckets", _, "plugin-bindings"] = parts[..] {
        let installation = q
            .body
            .as_ref()
            .and_then(|b| b.get("installation_id"))
            .and_then(Value::as_str);
        let mut created = json!({ "binding_id": "pb_1", "generation": "1" });
        if let Some(st) = d.faults.effective_state {
            created["effective_state"] = json!(st);
        }
        if let (Some(dc), "POST") = (d.faults.bind_refused, q.method.as_str()) {
            let (status, mut p) = problem(503, "plugin_missing", None);
            if let Some(p) = p.as_mut() {
                p["detail_code"] = json!(dc);
            }
            return (status, p);
        }
        return match q.method.as_str() {
            "POST" if q.if_match.is_some() => problem(412, "ERR_REVISION_CONFLICT", None),
            "POST" if q.idempotency_key.is_none() => {
                problem(428, "ERR_IDEMPOTENCY_KEY_REQUIRED", None)
            }
            "POST" if installation.is_some_and(|i| d.installs.lock().unwrap().contains_key(i)) => {
                (201, Some(created))
            }
            "POST" => problem(422, "MGT_FIELD_INVALID", Some("/installation_id")),
            _ => problem(404, "not_found", None),
        };
    }
    let [
        "",
        "v1",
        "tenants",
        tenant,
        "plugin-installations",
        ref rest @ ..,
    ] = parts[..]
    else {
        return problem(404, "not_found", None);
    };
    if tenant != "t1" && !d.faults.foreign_allowed {
        return problem(403, "permission_denied", None);
    }
    let view = |id: &str, (plugin, settings, version): &(String, Value, u64)| json!({ "id": id, "plugin": plugin, "settings": settings, "version": version });
    let mut m = d.installs.lock().unwrap();
    match (q.method.as_str(), rest) {
        // S3.3's install (#2581 shape: a `release_digest`, `{"installation_id","generation":"1"}`)
        ("POST", [])
            if q.body
                .as_ref()
                .and_then(|b| b.get("release_digest"))
                .is_some() =>
        {
            let id = format!("in_{}", m.len() + 1);
            let release = q.body.as_ref().map(|b| b["release_digest"].clone());
            m.insert(
                id.clone(),
                ("cp-007".to_owned(), release.unwrap_or_default(), 1),
            );
            (
                201,
                Some(json!({ "installation_id": id, "generation": "1" })),
            )
        }
        ("POST", []) => {
            let Some(plugin) = q
                .body
                .as_ref()
                .and_then(|b| b.get("plugin"))
                .and_then(Value::as_str)
            else {
                return problem(422, "validation_failed", Some("/plugin"));
            };
            let settings = q.body.as_ref().and_then(|b| b.get("settings")).cloned();
            let id = format!("pi-{}", m.len() + 1);
            let e = (plugin.to_owned(), settings.unwrap_or(json!({})), 1);
            let v = view(&id, &e);
            m.insert(id, e);
            (201, Some(v))
        }
        ("GET", [id]) => match m.get(*id) {
            Some(e) => (200, Some(view(id, e))),
            None => problem(404, "not_found", None),
        },
        ("PATCH", [id]) => match m.get_mut(*id) {
            None => problem(404, "not_found", None),
            Some(e) if q.if_match.as_deref() != Some(format!("\"{}\"", e.2).as_str()) => {
                problem(412, "precondition_failed", None)
            }
            Some(e) => {
                if let Some(s) = q.body.as_ref().and_then(|b| b.get("settings")) {
                    e.1 = s.clone();
                }
                e.2 += 1;
                (200, Some(view(id, e)))
            }
        },
        ("DELETE", [id]) => match m.remove(*id) {
            Some(_) => (204, None),
            None => problem(404, "not_found", None),
        },
        _ => problem(404, "not_found", None),
    }
}

async fn mgmt_conn<S: AsyncRead + AsyncWrite + Unpin>(
    mut c: BufStream<S>,
    d: &MgmtStub,
) -> std::io::Result<()> {
    let Some(raw) = http1::read_head(&mut c).await? else {
        return Ok(());
    };
    let req = http1::parse_request(&raw)?;
    let mut body = Vec::new();
    let fr = http1::framing(&req.headers, false)?;
    http1::read_body(&mut c, fr, 1 << 20, |b| body.extend_from_slice(b)).await?;
    let h = |n: &str| http1::header(&req.headers, n).map(str::to_owned);
    let q = MgmtReq {
        method: req.method.clone(),
        target: req.target.clone(),
        idempotency_key: h("idempotency-key"),
        if_match: h("if-match"),
        body: serde_json::from_slice(&body).ok(),
    };
    let bearer_ok = h("authorization") == Some(format!("Bearer {MGMT_TOKEN}"));
    d.log.lock().unwrap().push(q.clone());
    let (status, mut doc) = mgmt_route(d, &q, bearer_ok);
    if let (Some(code), Some(p)) = (d.faults.code_override, doc.as_mut())
        && !(200..300).contains(&status)
    {
        p["code"] = serde_json::Value::from(code);
    }
    let bytes = doc
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let ct = if (200..300).contains(&status) {
        "application/json"
    } else {
        "application/problem+json"
    };
    http1::write_head(
        &mut c,
        &format!("HTTP/1.1 {status} X"),
        &[
            ("content-type".into(), ct.into()),
            ("content-length".into(), bytes.len().to_string()),
        ],
    )
    .await?;
    c.write_all(&bytes).await?;
    c.flush().await
}

/// Starts the stub on `b`'s runtime: (stub, its CA, its binding for the implicit actor, its URL).
fn mgmt_stub(
    b: &Bed,
    faults: MgmtFaults,
) -> (
    Arc<MgmtStub>,
    CertificateDer<'static>,
    run::MgmtBinding,
    String,
) {
    let (ca, chain, key) = pki();
    let stub = Arc::new(MgmtStub {
        tls: agent_mgmt_tls(chain, key),
        faults,
        log: Mutex::new(Vec::new()),
        installs: Mutex::new(BTreeMap::new()),
    });
    let l =
        b.rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
    let url = format!("https://localhost:{}", l.local_addr().unwrap().port());
    let d = stub.clone();
    b.rt.spawn(async move {
        while let Ok((tcp, _)) = l.accept().await {
            let d = d.clone();
            tokio::spawn(async move {
                if let Ok(t) = tokio_rustls::TlsAcceptor::from(d.tls.clone())
                    .accept(tcp)
                    .await
                {
                    let _ = mgmt_conn(BufStream::new(t), &d).await;
                }
            });
        }
    });
    let client = nv_stx_scenarios::mgmt::HttpsClient::new(
        nv_stx_scenarios::mgmt::Endpoint::parse(&url).unwrap(),
        tls::client(vec![ca.clone()]).unwrap(),
        nv_stx_scenarios::mgmt::Secret::new(MGMT_TOKEN.into()).unwrap(),
    );
    let binding = run::MgmtBinding {
        actor: None,
        client: Arc::new(client),
    };
    (stub, ca, binding, url)
}

fn mgmt_scenario() -> Scenario {
    Scenario::parse(MGMT_SCENARIO).unwrap()
}

fn mgmt_opts(binding: &run::MgmtBinding, vars: &[(&str, &str)]) -> Options {
    Options {
        vars: vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        mgmt: vec![binding.clone()],
        ..opts()
    }
}

const MGMT_VARS: [(&str, &str); 2] = [("tenant", "t1"), ("plugin", PLUGIN)];

/// The token never reaches the evidence, and neither does a request or response body or a filled value.
fn no_mgmt_secret_or_value(o: &RunOutput) {
    let raw = String::from_utf8_lossy(&o.steps_raw).into_owned();
    let text = raw.clone() + &serde_json::to_string(&o.record).unwrap();
    assert!(!text.contains(MGMT_TOKEN), "the token reached the evidence");
    for v in [PLUGIN, "pi-1", "\"settings\""] {
        assert!(
            !raw.contains(v),
            "`{v}` (a body or filled value) reached steps.json.raw"
        );
    }
}

#[test]
fn mgmt_steps_pass_and_a_saved_id_is_reused_in_later_paths() {
    let b = bed(Faults::default());
    let (stub, _, binding, _) = mgmt_stub(&b, MgmtFaults::default());
    let o = b.rt.block_on(run::run(
        &mgmt_scenario(),
        &b.ep,
        &mgmt_opts(&binding, &MGMT_VARS),
    ));
    assert_eq!(o.record.outcome, Outcome::Pass, "{:#?}", o.steps);
    assert_eq!(results(&o), [StepResult::AsExpected; 8]);
    let observed: Vec<Option<u16>> = o.steps.iter().map(|s| s.observed_status).collect();
    let want: [u16; 8] = [200, 201, 200, 200, 422, 403, 204, 204];
    assert_eq!(observed, want.map(Some));
    let log = stub.log.lock().unwrap().clone();
    let lines: Vec<String> = log
        .iter()
        .map(|q| format!("{} {}", q.method, q.target))
        .collect();
    assert_eq!(
        lines,
        [
            "POST /v1/tenants/t1/plugin-installations",
            "GET /v1/tenants/t1/plugin-installations/pi-1",
            "PATCH /v1/tenants/t1/plugin-installations/pi-1",
            "POST /v1/tenants/t1/plugin-installations",
            "GET /v1/tenants/other/plugin-installations/pi-1",
            "DELETE /v1/tenants/t1/plugin-installations/pi-1",
        ]
    );
    assert_eq!(
        log[0].body,
        Some(serde_json::json!({ "plugin": PLUGIN, "settings": { "level": 3 } }))
    );
    assert_eq!(
        log[0].idempotency_key.as_deref(),
        Some("install-compress-zstd")
    );
    assert_eq!(
        log[2].if_match.as_deref(),
        Some("\"1\""),
        "the saved version"
    );
    assert!(
        stub.installs.lock().unwrap().is_empty(),
        "the DELETE step removed it"
    );
    assert_eq!(o.steps[1].saved, ["installation"]);
    assert_eq!(o.steps[2].saved, ["version"]);
    assert_eq!(
        (o.steps[1].method, o.steps[1].key.as_str()),
        (Some("POST"), "/v1/tenants/{tenant}/plugin-installations"),
        "the path as written"
    );
    assert_eq!(
        o.steps[4].observed_code.as_deref(),
        Some("validation_failed")
    );
    assert_eq!(o.steps[4].observed_pointers, ["/plugin"]);
    assert_eq!(o.record.assertions.len(), 8);
    assert!(o.record.assertions.iter().all(|a| a.passed));
    assert_eq!(o.record.assertions[1].id, "install");
    assert_eq!(o.record.assertions[4].id, "step-5-mgmt");
    assert!(o.cleanup.is_empty(), "{:?}", o.cleanup);
    no_mgmt_secret_or_value(&o);
    let (_, verdict) = validated(&o, "mgmt-pass");
    assert!(verdict.no_data_reasons.is_empty(), "{verdict:?}");
}

#[test]
fn a_mgmt_problem_code_mismatch_is_a_product_failure() {
    let b = bed(Faults::default());
    let (_, _, binding, _) = mgmt_stub(
        &b,
        MgmtFaults {
            code_override: Some("invalid_request"),
            ..MgmtFaults::default()
        },
    );
    let o = b.rt.block_on(run::run(
        &mgmt_scenario(),
        &b.ep,
        &mgmt_opts(&binding, &MGMT_VARS),
    ));
    assert_eq!(o.record.outcome, Outcome::ProductFailure);
    let d = o.deciding_step().unwrap();
    assert_eq!(
        (d.step, d.result, d.observed_status),
        (5, StepResult::Mismatch, Some(422)),
        "the status was right; the code was not"
    );
    assert_eq!(d.observed_code.as_deref(), Some("invalid_request"));
    assert_eq!(results(&o)[5..], [StepResult::NotRun; 3]);
    let failed: Vec<&str> = o
        .record
        .assertions
        .iter()
        .filter(|a| !a.passed)
        .map(|a| a.id.as_str())
        .collect();
    assert_eq!(failed, ["step-5-mgmt"]);
    // the S3 object the run put was cleaned up; a mgmt step is never undone
    assert_eq!(o.cleanup.len(), 1);
    assert_eq!(
        (o.cleanup[0].key.as_str(), o.cleanup[0].deleted),
        (MGMT_OBJECT, true)
    );
    no_mgmt_secret_or_value(&o);
    validated(&o, "mgmt-code");
}

#[test]
fn a_mgmt_negative_passes_refused_by_its_code_and_fails_when_accepted() {
    // PRESERVE: the foreign-tenant read is refused 403 permission_denied
    let b = bed(Faults::default());
    let (_, _, binding, _) = mgmt_stub(&b, MgmtFaults::default());
    let o = b.rt.block_on(run::run(
        &mgmt_scenario(),
        &b.ep,
        &mgmt_opts(&binding, &MGMT_VARS),
    ));
    assert_eq!(o.record.outcome, Outcome::Pass);
    let neg = o
        .record
        .assertions
        .iter()
        .find(|a| a.id == "foreign")
        .unwrap();
    assert_eq!(neg.polarity, evidence::Polarity::Negative);
    assert_eq!(neg.paired_positive.as_deref(), Some("own"));
    assert_eq!(neg.expected_guard.as_deref(), Some("permission_denied"));
    assert_eq!(neg.observed_guard.as_deref(), Some("permission_denied"));
    assert!(neg.passed);
    validated(&o, "mgmt-neg-refused");
    // DENY: a stub that serves the foreign route: the forbidden read was accepted
    let b = bed(Faults::default());
    let (_, _, binding, _) = mgmt_stub(
        &b,
        MgmtFaults {
            foreign_allowed: true,
            ..MgmtFaults::default()
        },
    );
    let o = b.rt.block_on(run::run(
        &mgmt_scenario(),
        &b.ep,
        &mgmt_opts(&binding, &MGMT_VARS),
    ));
    assert_eq!(o.record.outcome, Outcome::ProductFailure);
    let d = o.deciding_step().unwrap();
    assert_eq!(
        (d.step, d.result, d.observed_status),
        (6, StepResult::Mismatch, Some(200))
    );
    let neg = o
        .record
        .assertions
        .iter()
        .find(|a| a.id == "foreign")
        .unwrap();
    assert_eq!(
        neg.observed_guard.as_deref(),
        Some(evidence::OBSERVED_ACCEPTED)
    );
    assert!(!neg.passed);
    no_mgmt_secret_or_value(&o);
    let (_, verdict) = validated(&o, "mgmt-neg-accepted");
    assert!(verdict.no_data_reasons.is_empty(), "{verdict:?}");
}

/// S3.11: a negative step paired `expired-or-revoked-vs-valid` is recorded with the testkit's `ExpiredOrRevokedVsValid`
/// pairing and validates; ALLOW: refused by its guard it passes; DENY: accepted it fails as a product failure.
#[test]
fn an_expired_or_revoked_pairing_is_recorded_as_the_testkits() {
    let from = "pairing = \"denied-vs-permitted-same-fixture\", guard = \"permission_denied\"";
    assert!(MGMT_SCENARIO.contains(from), "fixture drift");
    let sc = Scenario::parse(&MGMT_SCENARIO.replacen(
        from,
        "pairing = \"expired-or-revoked-vs-valid\", guard = \"permission_denied\"",
        1,
    ))
    .unwrap();
    for (foreign_allowed, outcome, passed) in [
        (false, Outcome::Pass, true),
        (true, Outcome::ProductFailure, false),
    ] {
        let b = bed(Faults::default());
        let (_, _, binding, _) = mgmt_stub(
            &b,
            MgmtFaults {
                foreign_allowed,
                ..MgmtFaults::default()
            },
        );
        let o =
            b.rt.block_on(run::run(&sc, &b.ep, &mgmt_opts(&binding, &MGMT_VARS)));
        assert_eq!(o.record.outcome, outcome);
        let neg = o
            .record
            .assertions
            .iter()
            .find(|a| a.id == "foreign")
            .unwrap();
        assert_eq!(
            neg.pairing,
            Some(evidence::Pairing::ExpiredOrRevokedVsValid)
        );
        assert_eq!(neg.paired_positive.as_deref(), Some("own"));
        assert_eq!(neg.passed, passed);
        validated(
            &o,
            if passed {
                "mgmt-neg-expired-refused"
            } else {
                "mgmt-neg-expired-accepted"
            },
        );
    }
}

#[test]
fn a_mgmt_501_is_unsupported() {
    let b = bed(Faults::default());
    let (_, _, binding, _) = mgmt_stub(
        &b,
        MgmtFaults {
            not_implemented: true,
            ..MgmtFaults::default()
        },
    );
    let o = b.rt.block_on(run::run(
        &mgmt_scenario(),
        &b.ep,
        &mgmt_opts(&binding, &MGMT_VARS),
    ));
    assert_eq!(o.record.outcome, Outcome::Unsupported);
    let d = o.deciding_step().unwrap();
    assert_eq!(
        (d.step, d.result, d.observed_status),
        (2, StepResult::Unsupported, Some(501))
    );
    assert_eq!(d.observed_code.as_deref(), Some("feature_not_installed"));
    assert_eq!(o.record.assertions.len(), 1, "only the put's");
    assert!(o.record.assertions.iter().all(|a| a.passed));
    validated(&o, "mgmt-501");
}

#[test]
fn an_unfilled_placeholder_or_a_missing_binding_sends_nothing_and_is_a_harness_failure() {
    let b = bed(Faults::default());
    let (stub, _, binding, _) = mgmt_stub(&b, MgmtFaults::default());
    // no value for {plugin}
    let o = b.rt.block_on(run::run(
        &mgmt_scenario(),
        &b.ep,
        &mgmt_opts(&binding, &[("tenant", "t1")]),
    ));
    assert_eq!(o.record.outcome, Outcome::HarnessFailure);
    let d = o.deciding_step().unwrap();
    assert_eq!((d.step, d.result), (2, StepResult::NotSent));
    let why = o.record.harness_failure.as_deref().unwrap_or_default();
    assert!(
        why.contains("nothing was sent") && why.contains("placeholder `{plugin}` has no value"),
        "{why}"
    );
    assert!(stub.log.lock().unwrap().is_empty(), "nothing was sent");
    assert!(o.record.assertions.iter().all(|a| a.passed));
    validated(&o, "mgmt-unfilled");
    // no management endpoint bound
    let o = b.rt.block_on(run::run(
        &mgmt_scenario(),
        &b.ep,
        &Options {
            vars: mgmt_opts(&binding, &MGMT_VARS).vars,
            ..opts()
        },
    ));
    assert_eq!(o.record.outcome, Outcome::HarnessFailure);
    assert_eq!(o.deciding_step().unwrap().result, StepResult::NotSent);
    assert!(stub.log.lock().unwrap().is_empty(), "nothing was sent");
    // the CLI refuses that before any request
    let sc = mgmt_scenario();
    let e = run::check_mgmt(&sc, [None::<&str>; 0]).unwrap_err();
    assert!(e.contains("no management endpoint is bound"), "{e}");
    assert!(run::check_mgmt(&sc, [None::<&str>]).is_ok());
    assert!(
        run::check_mgmt(&sc, [None::<&str>, None])
            .unwrap_err()
            .contains("twice")
    );
    assert!(
        run::check_mgmt(&sc, [Some("a")])
            .unwrap_err()
            .contains("not a declared")
    );
}

#[test]
fn the_cli_reads_the_mgmt_token_from_a_0600_file_and_never_prints_it() {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let b = bed(Faults::default());
    let (stub, mgmt_ca, _, url) = mgmt_stub(&b, MgmtFaults::default());
    let dir = scratch("cli-mgmt");
    let sc_dir = dir.join("mgt").join("plugin-installation");
    std::fs::create_dir_all(&sc_dir).unwrap();
    let sc_file = sc_dir.join("scenario.toml");
    std::fs::write(&sc_file, MGMT_SCENARIO).unwrap();
    // one --ca file trusts both the S3 double and the management stub
    let ca = dir.join("ca.pem");
    std::fs::write(
        &ca,
        pem("CERTIFICATE", &b.ca) + &pem("CERTIFICATE", &mgmt_ca),
    )
    .unwrap();
    let private = |name: &str, text: &str| {
        let p = dir.join(name);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
        p
    };
    let creds = private(
        "creds",
        &format!("access_key_id={ACCESS_KEY}\nsecret_access_key={SECRET}\n"),
    );
    let token = private("token", &format!("{MGMT_TOKEN}\n"));
    let cli = |out: &str, mgmt: &[String]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_nv-stx-scenarios"))
            .args(["scenario", "run"])
            .arg(&sc_file)
            .arg("--endpoint")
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
            ])
            .args(["--var", "tenant=t1", "--var"])
            .arg(format!("plugin={PLUGIN}"))
            .arg("--out")
            .arg(dir.join(out))
            .args(mgmt)
            .output()
            .unwrap()
    };
    let bind = ["--mgmt".to_owned(), format!("{url},{}", token.display())];
    let o = cli("out", &bind);
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("scenario mgt/plugin-installation: Pass; cells: pass 1, not-available 0, fail 0, no-data 0; record"),
        "{stdout}"
    );
    assert!(!stdout.contains(MGMT_TOKEN) && !stderr.contains(MGMT_TOKEN));
    for f in [run::RECORD_FILE, run::STEPS_RAW] {
        let text = std::fs::read_to_string(dir.join("out").join(f)).unwrap();
        assert!(!text.contains(MGMT_TOKEN), "{f} holds the token");
    }
    let sent = stub.log.lock().unwrap().len();
    assert_eq!(sent, 6, "the six mgmt steps reached the stub");
    // DENY: no --mgmt for a scenario with mgmt steps, and a token file others can read, are usage errors; nothing runs
    let o = cli("unbound", &[]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("no management endpoint is bound"));
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o644)).unwrap();
    let o = cli("wide", &bind);
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains("0600") && !stderr.contains(MGMT_TOKEN),
        "{stderr}"
    );
    assert_eq!(
        stub.log.lock().unwrap().len(),
        sent,
        "the refused runs sent nothing"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// The tier-B driver class (WP-D4-02 task 3; `io/storage-restart-read-back`): fault steps go to an external lab fault
// controller, here a fake one written at test time (a `sh` script keeping the target's state in a file and logging every
// argv), never to the product. PRESERVE: a matching precheck fires the fault, the postcheck verifies it and the run
// passes with `fault_injection`. DENY: a mismatched precheck, a dry run, no controller, a controller whose action does
// not take effect and one that hangs all fire nothing (or record nothing as fired) and are never `Pass`.

const TIER_B_EXAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/io/storage-restart-read-back/scenario.toml"
);
const SERVICE: &str = "nv-stx-storage.service";

/// The fake controller: `status` prints the state file; `stop`/`start` rewrite it unless `lie` exists; `hang` makes
/// every run sleep; `slow-stop` makes `stop` wait 0.3 s before it acts; `probe` (the test's own readiness check) exits
/// 0 unlogged.
const FAKE_CONTROLLER: &str = r#"#!/bin/sh
d=$(dirname "$0")
[ "$1" = probe ] && exit 0
printf '%s\n' "$*" >> "$d/log"
[ -e "$d/hang" ] && exec sleep 30
[ "$1" = stop ] && [ -e "$d/slow-stop" ] && sleep 0.3
case "$1" in
  status) cat "$d/state" ;;
  stop) [ -e "$d/lie" ] || echo stopped > "$d/state" ;;
  start) [ -e "$d/lie" ] || echo running > "$d/state" ;;
  *) exit 9 ;;
esac
"#;

struct Ctl {
    dir: PathBuf,
    path: PathBuf,
}

impl Ctl {
    fn new(tag: &str, state: &str) -> Ctl {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch(tag);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fault-ctl");
        std::fs::write(&path, FAKE_CONTROLLER).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(dir.join("state"), format!("{state}\n")).unwrap();
        // a fork elsewhere in this test process may still hold the new file open for writing (ETXTBSY): wait it out
        for _ in 0..200 {
            match std::process::Command::new(&path).arg("probe").status() {
                Ok(s) if s.success() => return Ctl { dir, path },
                _ => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        panic!("HARNESS: the fake controller never ran");
    }

    fn log(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn state(&self) -> String {
        std::fs::read_to_string(self.dir.join("state"))
            .unwrap()
            .trim()
            .to_owned()
    }

    fn flag(&self, name: &str) {
        std::fs::write(self.dir.join(name), "").unwrap();
    }
}

impl Drop for Ctl {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The bound nv-stxctl profile name the tests pass with `--nvstxctl-arg` (never recorded).
const NV_PROFILE: &str = "lab-profile-x7";

/// The fake nv-stxctl: logs its argv; `hang` makes it sleep; `exit-<w1>-<w2>` (else `exit`) holds the code it exits
/// with, else 0; `probe` (the test's own readiness check) exits 0 unlogged.
const FAKE_NVSTXCTL: &str = r#"#!/bin/sh
d=$(dirname "$0")
[ "$1" = probe ] && exit 0
printf '%s\n' "$*" >> "$d/log"
[ -e "$d/hang" ] && exec sleep 30
[ -e "$d/exit-$1-$2" ] && exit "$(cat "$d/exit-$1-$2")"
[ -e "$d/exit" ] && exit "$(cat "$d/exit")"
exit 0
"#;

struct Nvstxctl {
    dir: PathBuf,
    path: PathBuf,
}

impl Nvstxctl {
    fn new(tag: &str) -> Nvstxctl {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch(tag);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nv-stxctl");
        std::fs::write(&path, FAKE_NVSTXCTL).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        // ETXTBSY from a fork elsewhere in this process: wait it out, as for the fake controller
        for _ in 0..200 {
            match std::process::Command::new(&path).arg("probe").status() {
                Ok(s) if s.success() => return Nvstxctl { dir, path },
                _ => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        panic!("HARNESS: the fake nv-stxctl never ran");
    }

    fn log(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn set(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join(name), text).unwrap();
    }

    fn clear(&self) {
        for f in ["log", "hang", "exit"] {
            let _ = std::fs::remove_file(self.dir.join(f));
        }
    }
}

impl Drop for Nvstxctl {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The shipped tier-B example with its waits cut to 1 ms.
fn tier_b_example() -> Scenario {
    let mut sc = Scenario::load(Path::new(TIER_B_EXAMPLE)).unwrap();
    for s in &mut sc.steps {
        if s.op == nv_stx_scenarios::scenario::Op::Wait {
            s.ms = Some(1);
        }
    }
    sc
}

/// The tier-B example's binding: its management endpoint, its fault controller and the fake nv-stxctl its ctl step
/// (`readiness show`) runs.
fn tier_b_opts(
    binding: &run::MgmtBinding,
    ctl: Option<&Ctl>,
    nv: &Nvstxctl,
    dry_run: bool,
) -> Options {
    Options {
        mgmt: vec![binding.clone()],
        fault_controller: ctl.map(|c| c.path.clone()),
        dry_run_faults: dry_run,
        nvstxctl: Some(nv.path.clone()),
        nvstxctl_args: vec!["--profile".to_owned(), NV_PROFILE.to_owned()],
        ..opts()
    }
}

fn raw_steps(o: &RunOutput) -> serde_json::Value {
    serde_json::from_slice(&o.steps_raw).unwrap()
}

fn line(verb: &str) -> String {
    format!("{verb} os-service {SERVICE}")
}

#[test]
fn a_matching_precheck_fires_the_fault_and_records_it() {
    let b = bed(Faults::default());
    let (stub, _, binding, _) = mgmt_stub(&b, MgmtFaults::default());
    let ctl = Ctl::new("tierb-fire", "running");
    let nv = Nvstxctl::new("tierb-fire-nv");
    let o = b.rt.block_on(run::run(
        &tier_b_example(),
        &b.ep,
        &tier_b_opts(&binding, Some(&ctl), &nv, false),
    ));
    assert_eq!(o.record.outcome, Outcome::Pass, "{:?}", o.steps);
    assert!(
        o.record.labels.is_empty(),
        "a real run is not labelled a dry run"
    );
    // precheck, action, postcheck for the stop, then for the start
    assert_eq!(
        ctl.log(),
        [
            line("status"),
            line("stop"),
            line("status"),
            line("status"),
            line("start"),
            line("status")
        ]
    );
    assert_eq!(
        ctl.state(),
        "running",
        "the scenario restored what it faulted"
    );
    let fi = o.record.fault_injection.clone().unwrap();
    assert_eq!(
        fi.fault,
        format!("os-service stop {SERVICE}; os-service start {SERVICE}")
    );
    assert_eq!(fi.positive_precheck, "get-before");
    // the faults are no assertions: put, get, health, get-after, health-after, readiness-after (ctl), delete
    assert_eq!(o.record.assertions.len(), 7);
    // the ctl step ran the bound nv-stxctl once, its words first, then the bound arguments
    assert_eq!(nv.log(), [format!("readiness show --profile {NV_PROFILE}")]);
    assert_eq!(stub.log.lock().unwrap().len(), 2, "both health checks");
    let (_, verdict) = validated(&o, "tierb-fire");
    assert!(verdict.no_data_reasons.is_empty());
    let raw = raw_steps(&o);
    assert_eq!(
        (&raw["class"], &raw["fault_dry_run"]),
        (&serde_json::json!("tier-b"), &serde_json::json!(false))
    );
    let f = &raw["steps"][3]["fault"];
    assert_eq!(
        f["precheck"]["command"],
        serde_json::json!(["<fault-controller>", "status", "os-service", SERVICE])
    );
    assert_eq!(
        (
            &f["precheck"]["expected"],
            &f["precheck"]["observed"],
            &f["precheck"]["ok"]
        ),
        (
            &serde_json::json!("running"),
            &serde_json::json!("running"),
            &serde_json::json!(true)
        )
    );
    assert_eq!(f["action_run"]["command"][1], "stop");
    assert_eq!(f["action_run"]["exit"], 0);
    assert!(
        f["action_run"]["started_utc"]
            .as_str()
            .unwrap()
            .ends_with('Z')
    );
    assert_eq!(f["postcheck"]["observed"], "stopped");
    assert_eq!(
        (&f["dry_run"], &f["fired"]),
        (&serde_json::json!(false), &serde_json::json!(true))
    );
    let text = String::from_utf8_lossy(&o.steps_raw);
    assert!(
        !text.contains(ctl.dir.to_str().unwrap()),
        "the controller is recorded by role, never by its path"
    );
}

#[test]
fn a_precheck_mismatch_fires_nothing() {
    let b = bed(Faults::default());
    let (_, _, binding, _) = mgmt_stub(&b, MgmtFaults::default());
    let ctl = Ctl::new("tierb-mismatch", "stopped");
    let nv = Nvstxctl::new("tierb-mismatch-nv");
    let o = b.rt.block_on(run::run(
        &tier_b_example(),
        &b.ep,
        &tier_b_opts(&binding, Some(&ctl), &nv, false),
    ));
    assert_eq!(o.record.outcome, Outcome::HarnessFailure);
    assert_eq!(ctl.log(), [line("status")], "only the precheck ran");
    assert_eq!(ctl.state(), "stopped");
    let d = o.deciding_step().unwrap();
    assert_eq!((d.step, d.result), (4, StepResult::PrecheckFailed));
    assert!(
        o.record
            .harness_failure
            .as_deref()
            .unwrap()
            .contains("is `stopped`, expected `running`: nothing was fired"),
        "{:?}",
        o.record.harness_failure
    );
    assert!(o.record.fault_injection.is_none());
    assert!(o.steps[4..].iter().all(|s| s.result == StepResult::NotRun));
    let f = &raw_steps(&o)["steps"][3]["fault"];
    assert_eq!(
        (
            &f["precheck"]["observed"],
            &f["precheck"]["ok"],
            &f["action_run"],
            &f["fired"]
        ),
        (
            &serde_json::json!("stopped"),
            &serde_json::json!(false),
            &serde_json::Value::Null,
            &serde_json::json!(false)
        )
    );
    // the object the run wrote is cleaned up
    assert!(o.cleanup.iter().all(|c| c.deleted) && o.cleanup.len() == 1);
    validated(&o, "tierb-mismatch");
}

#[test]
fn a_dry_run_fires_nothing_and_is_labelled_never_a_pass() {
    let b = bed(Faults::default());
    let (_, _, binding, _) = mgmt_stub(&b, MgmtFaults::default());
    let ctl = Ctl::new("tierb-dry", "running");
    let nv = Nvstxctl::new("tierb-dry-nv");
    let o = b.rt.block_on(run::run(
        &tier_b_example(),
        &b.ep,
        &tier_b_opts(&binding, Some(&ctl), &nv, true),
    ));
    assert_eq!(o.record.outcome, Outcome::HarnessFailure);
    // XO 17 Nov (#2902 M2): the record itself says it was a dry run
    assert_eq!(o.record.labels, [run::FAULT_DRY_RUN_LABEL]);
    assert!(
        o.record
            .harness_failure
            .as_deref()
            .unwrap()
            .starts_with("dry run (--dry-run-faults): 2 fault step(s) prechecked and never fired"),
        "{:?}",
        o.record.harness_failure
    );
    assert_eq!(
        ctl.log(),
        [line("status"), line("status")],
        "every precheck ran, no action"
    );
    assert_eq!(ctl.state(), "running");
    assert!(o.record.fault_injection.is_none(), "no fault happened");
    assert_eq!(
        (o.steps[3].result, o.steps[5].result),
        (StepResult::DryRun, StepResult::DryRun)
    );
    // the S3, mgmt and ctl steps all ran and held; the outcome is still no Pass
    assert_eq!(o.record.assertions.len(), 7);
    assert!(o.record.assertions.iter().all(|a| a.passed));
    assert_eq!(o.deciding_step().unwrap().step, 4);
    let raw = raw_steps(&o);
    assert_eq!(raw["fault_dry_run"], true);
    for (i, ok) in [(3, serde_json::json!(true)), (5, serde_json::Value::Null)] {
        let f = &raw["steps"][i]["fault"];
        assert_eq!(
            (
                &f["dry_run"],
                &f["fired"],
                &f["action_run"],
                &f["precheck"]["ok"]
            ),
            (
                &serde_json::json!(true),
                &serde_json::json!(false),
                &serde_json::Value::Null,
                &ok
            ),
            "step {}",
            i + 1
        );
    }
    validated(&o, "tierb-dry");
    // a dry run still judges the precheck: a mismatch is the precheck's HarnessFailure, not the dry run's
    let ctl = Ctl::new("tierb-dry-mismatch", "stopped");
    let o = b.rt.block_on(run::run(
        &tier_b_example(),
        &b.ep,
        &tier_b_opts(&binding, Some(&ctl), &nv, true),
    ));
    assert_eq!(o.record.outcome, Outcome::HarnessFailure);
    assert_eq!(
        o.deciding_step().unwrap().result,
        StepResult::PrecheckFailed
    );
    assert_eq!(ctl.log(), [line("status")]);
}

#[test]
fn no_controller_or_a_failing_controller_records_no_fault() {
    let b = bed(Faults::default());
    let (_, _, binding, _) = mgmt_stub(&b, MgmtFaults::default());
    let nv = Nvstxctl::new("tierb-unbound-nv");
    // no controller bound: nothing is fired
    let o = b.rt.block_on(run::run(
        &tier_b_example(),
        &b.ep,
        &tier_b_opts(&binding, None, &nv, false),
    ));
    assert_eq!(o.record.outcome, Outcome::HarnessFailure);
    assert_eq!(o.deciding_step().unwrap().result, StepResult::NotSent);
    assert!(o.record.fault_injection.is_none());
    validated(&o, "tierb-unbound");
    // the action exits 0 but the target's state never changes: the postcheck refuses to call it fired
    let ctl = Ctl::new("tierb-lie", "running");
    ctl.flag("lie");
    let o = b.rt.block_on(run::run(
        &tier_b_example(),
        &b.ep,
        &tier_b_opts(&binding, Some(&ctl), &nv, false),
    ));
    assert_eq!(o.record.outcome, Outcome::HarnessFailure);
    let d = o.deciding_step().unwrap();
    assert_eq!((d.step, d.result), (4, StepResult::ControllerFailed));
    assert!(
        d.detail.as_deref().unwrap().starts_with("postcheck:"),
        "{d:?}"
    );
    assert!(o.record.fault_injection.is_none());
    assert_eq!(ctl.log(), [line("status"), line("stop"), line("status")]);
    validated(&o, "tierb-lie");
    // a controller that never exits is killed at the step timeout
    let ctl = Ctl::new("tierb-hang", "running");
    ctl.flag("hang");
    let o = b.rt.block_on(run::run(
        &tier_b_example(),
        &b.ep,
        &Options {
            step_timeout: Duration::from_secs(2),
            ..tier_b_opts(&binding, Some(&ctl), &nv, false)
        },
    ));
    assert_eq!(o.record.outcome, Outcome::HarnessFailure);
    let d = o.deciding_step().unwrap();
    assert_eq!(d.result, StepResult::ControllerFailed);
    assert!(
        d.detail.as_deref().unwrap().contains("did not exit within"),
        "{d:?}"
    );
    assert_eq!(
        ctl.log(),
        [line("status")],
        "no action after a failed precheck"
    );
}

/// PRESERVE: a scenario without `class` runs and records exactly as before: no `class`, `fault_dry_run` or `fault` in
/// its raw result and no `fault_injection`.
#[test]
fn a_scenario_without_class_is_unchanged() {
    let b = bed(Faults::default());
    let sc = shipped();
    assert_eq!(sc.class, None);
    let o = b.rt.block_on(run::run(&sc, &b.ep, &opts()));
    assert_eq!(o.record.outcome, Outcome::Pass);
    assert!(o.record.fault_injection.is_none());
    let raw = raw_steps(&o);
    let mut keys: Vec<&str> = raw
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["cleanup", "endpoint", "kind", "scenario", "steps"]);
    assert!(
        raw["steps"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s.get("fault").is_none())
    );
}

#[test]
fn the_cli_binds_the_fault_controller_and_dry_runs_the_example() {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let b = bed(Faults::default());
    let (stub, mgmt_ca, _, url) = mgmt_stub(&b, MgmtFaults::default());
    let ctl = Ctl::new("cli-tierb-ctl", "running");
    let nv = Nvstxctl::new("cli-tierb-nv");
    let dir = scratch("cli-tierb");
    let sc_dir = dir.join("io").join("storage-restart-read-back");
    std::fs::create_dir_all(&sc_dir).unwrap();
    let sc_file = sc_dir.join("scenario.toml");
    let text = std::fs::read_to_string(TIER_B_EXAMPLE)
        .unwrap()
        .replace("ms = 5000", "ms = 1")
        .replace("ms = 30000", "ms = 1");
    std::fs::write(&sc_file, text).unwrap();
    let ca = dir.join("ca.pem");
    std::fs::write(
        &ca,
        pem("CERTIFICATE", &b.ca) + &pem("CERTIFICATE", &mgmt_ca),
    )
    .unwrap();
    let private = |name: &str, text: &str| {
        let p = dir.join(name);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
        p
    };
    let creds = private(
        "creds",
        &format!("access_key_id={ACCESS_KEY}\nsecret_access_key={SECRET}\n"),
    );
    let token = private("token", &format!("{MGMT_TOKEN}\n"));
    let cli = |file: &Path, out: &str, extra: &[String]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_nv-stx-scenarios"))
            .args(["scenario", "run"])
            .arg(file)
            .arg("--endpoint")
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
            ])
            .arg("--out")
            .arg(dir.join(out))
            .args(extra)
            .output()
            .unwrap()
    };
    // the bound nv-stxctl arguments include `--ca` and `--endpoint`, this command's own flag names: they are taken
    // out before its flags are read, so they reach nv-stxctl only
    let nv_bound = [
        "--profile",
        NV_PROFILE,
        "--endpoint",
        "nv-endpoint-x7",
        "--ca",
        "nv-ca-x7",
    ];
    let mut mgmt = vec![
        "--mgmt".to_owned(),
        format!("{url},{}", token.display()),
        "--nvstxctl".to_owned(),
        nv.path.to_str().unwrap().to_owned(),
    ];
    for a in nv_bound {
        mgmt.extend(["--nvstxctl-arg".to_owned(), a.to_owned()]);
    }
    let with = |more: &[&str]| -> Vec<String> {
        mgmt.iter()
            .cloned()
            .chain(more.iter().map(|s| (*s).to_owned()))
            .collect()
    };
    let ctl_path = ctl.path.to_str().unwrap();
    // the development dry run over the public interfaces: exit 3, labelled, nothing fired
    let o = cli(
        &sc_file,
        "dry",
        &with(&["--fault-controller", ctl_path, "--dry-run-faults"]),
    );
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(3), "{stdout}{stderr}");
    assert!(
        stdout.contains("scenario io/storage-restart-read-back: HarnessFailure (step 4 fault"),
        "{stdout}"
    );
    assert!(stdout.contains("DryRun"), "{stdout}");
    assert_eq!(ctl.log(), [line("status"), line("status")]);
    let raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("dry").join(run::STEPS_RAW)).unwrap())
            .unwrap();
    assert_eq!(raw["fault_dry_run"], true);
    let rec: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("dry").join(run::RECORD_FILE)).unwrap())
            .unwrap();
    assert_eq!(rec["labels"], serde_json::json!(["fault-dry-run"]));
    assert_eq!(stub.log.lock().unwrap().len(), 2);
    assert_eq!(
        nv.log(),
        [format!("readiness show {}", nv_bound.join(" "))],
        "the ctl step ran with the bound arguments after its words"
    );
    for f in [run::RECORD_FILE, run::STEPS_RAW] {
        let text = std::fs::read_to_string(dir.join("dry").join(f)).unwrap();
        for v in [
            NV_PROFILE,
            "nv-endpoint-x7",
            "nv-ca-x7",
            nv.dir.to_str().unwrap(),
        ] {
            assert!(!text.contains(v), "{f} holds a bound nv-stxctl value");
        }
    }
    // DENY (XO 17 Nov, #2902 M2 MAJOR): a misspelt --dry-run-faults is refused before anything runs; the controller
    // is never called (not even `status`) and nothing reaches the endpoints
    let before = (ctl.log().len(), stub.log.lock().unwrap().len());
    for typo in ["--dry-run-fault", "--dryrun-faults", "--dry-run-faults=1"] {
        let o = cli(
            &sc_file,
            "typo",
            &with(&["--fault-controller", ctl_path, typo]),
        );
        assert_eq!(o.status.code(), Some(2), "{typo}");
        assert!(
            String::from_utf8_lossy(&o.stderr).contains(&format!("unknown flag `{typo}`")),
            "{typo}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(!dir.join("typo").exists(), "{typo}: no record written");
    }
    // a stray value is refused without being echoed (it could be a credential)
    let o = cli(
        &sc_file,
        "typo",
        &with(&["--fault-controller", ctl_path, "s3cr3t-value"]),
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&o.stderr).contains("s3cr3t-value"));
    assert_eq!(
        (ctl.log().len(), stub.log.lock().unwrap().len()),
        before,
        "the refused runs called no controller and sent nothing"
    );
    // DENY: a fault scenario without --fault-controller, --dry-run-faults without it, and --fault-controller for a
    // scenario with no fault step are usage errors; nothing runs
    let before = (ctl.log().len(), stub.log.lock().unwrap().len());
    let o = cli(&sc_file, "unbound", &with(&["--dry-run-faults"]));
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("bind the lab fault controller"));
    let o = cli(
        &sc_file,
        "not-exec",
        &with(&["--fault-controller", ca.to_str().unwrap()]),
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("not an executable file"));
    let shipped = Path::new(SHIPPED);
    let o = cli(
        shipped,
        "no-faults",
        &["--fault-controller".to_owned(), ctl_path.to_owned()],
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("the scenario has no fault step"));
    let o = cli(shipped, "dry-alone", &["--dry-run-faults".to_owned()]);
    assert_eq!(o.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("--dry-run-faults needs --fault-controller")
    );
    // DENY: a ctl scenario without --nvstxctl, --nvstxctl for a scenario with no ctl step, --nvstxctl-arg without
    // --nvstxctl and a non-executable --nvstxctl are usage errors; nothing runs
    let fault_bound = [
        "--mgmt".to_owned(),
        format!("{url},{}", token.display()),
        "--fault-controller".to_owned(),
        ctl_path.to_owned(),
        "--dry-run-faults".to_owned(),
    ];
    let o = cli(&sc_file, "nv-unbound", &fault_bound);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("bind nv-stxctl with --nvstxctl"));
    let nv_path = nv.path.to_str().unwrap().to_owned();
    let o = cli(
        shipped,
        "nv-no-ctl",
        &["--nvstxctl".to_owned(), nv_path.clone()],
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("the scenario has no ctl step"));
    let o = cli(
        shipped,
        "nv-arg-alone",
        &["--nvstxctl-arg".to_owned(), "--profile".to_owned()],
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--nvstxctl-arg needs --nvstxctl"));
    let mut not_exec = fault_bound.to_vec();
    not_exec.extend(["--nvstxctl".to_owned(), ca.to_str().unwrap().to_owned()]);
    let o = cli(&sc_file, "nv-not-exec", &not_exec);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--nvstxctl: not an executable file"));
    assert_eq!(
        (
            ctl.log().len(),
            stub.log.lock().unwrap().len(),
            nv.log().len()
        ),
        (before.0, before.1, 1),
        "the refused runs sent nothing"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// The tier-B `ctl` step (WP-D4-02 task 3; XO ruling, 17 November 2026): an allowlisted nv-stxctl command runs through
// the bound program, here a fake one written at test time, and is judged on its exit code; nothing else of it reaches
// the evidence.

const CTL_SCENARIO: &str = r#"
schema  = "nv-stx.scenario.v1"
class   = "tier-b"
code    = "mgt"
name    = "ctl"
seed    = 1
purpose = "p"

[health]
probes = ["s3-endpoint-reachable"]

[[step]]
id  = "ready"
op  = "ctl"
ctl = ["readiness", "show"]

[[step]]
op  = "ctl"
ctl = ["node", "show", "{node}"]

[[step]]
op     = "ctl"
ctl    = ["backup", "status"]
expect = { exit = 9 }
"#;

/// A node ID value the scenario fills from `--var`: an argument value, never recorded.
const NODE_VALUE: &str = "nd_value_q9z";

fn ctl_opts(nv: Option<&Nvstxctl>, node: &str) -> Options {
    Options {
        nvstxctl: nv.map(|n| n.path.clone()),
        nvstxctl_args: vec!["--profile".to_owned(), NV_PROFILE.to_owned()],
        vars: [("node".to_owned(), node.to_owned())].into_iter().collect(),
        ..opts()
    }
}

/// ALLOW: each allowlisted command runs as `<words> <bound args> <step args>`, with its placeholder filled, and an
/// expected non-zero exit (9) holds; the run passes with one positive assertion per ctl step. The record and
/// `steps.json.raw` keep the words, counts, exits and times, never an argument value, a bound argument or the path.
#[test]
fn an_allowlisted_ctl_command_runs_and_its_exit_is_judged() {
    let b = bed(Faults::default());
    let nv = Nvstxctl::new("ctl-allow");
    nv.set("exit-backup-status", "9");
    let sc = Scenario::parse(CTL_SCENARIO).unwrap();
    let o =
        b.rt.block_on(run::run(&sc, &b.ep, &ctl_opts(Some(&nv), NODE_VALUE)));
    assert_eq!(o.record.outcome, Outcome::Pass, "{:?}", o.steps);
    assert_eq!(
        nv.log(),
        [
            format!("readiness show --profile {NV_PROFILE}"),
            format!("node show --profile {NV_PROFILE} {NODE_VALUE}"),
            format!("backup status --profile {NV_PROFILE}"),
        ]
    );
    let ids: Vec<_> = o.record.assertions.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, ["ready", "step-2-ctl", "step-3-ctl"]);
    assert!(o.record.assertions.iter().all(|a| a.passed));
    let (record, _) = validated(&o, "ctl-allow");
    let raw = raw_steps(&o);
    let s2 = &raw["steps"][1];
    assert_eq!(
        (&s2["op"], &s2["key"]),
        (&serde_json::json!("ctl"), &serde_json::json!("node show"))
    );
    let c = &s2["ctl"];
    assert_eq!(
        (
            &c["program"],
            &c["words"],
            &c["args"],
            &c["bound_args"],
            &c["expected_exit"],
            &c["exit"]
        ),
        (
            &serde_json::json!("<nvstxctl>"),
            &serde_json::json!(["node", "show"]),
            &serde_json::json!(1),
            &serde_json::json!(2),
            &serde_json::json!(0),
            &serde_json::json!(0)
        )
    );
    assert!(c["started_utc"].as_str().unwrap().ends_with('Z'));
    assert_eq!(raw["steps"][2]["ctl"]["exit"], 9);
    let text = String::from_utf8_lossy(&o.steps_raw).into_owned() + &record.to_string();
    for v in [
        NODE_VALUE,
        NV_PROFILE,
        "--profile",
        nv.dir.to_str().unwrap(),
    ] {
        assert!(!text.contains(v), "the evidence holds `{v}`");
    }
}

/// The exit judgement on a real run: an unexpected exit is ProductFailure (4), Unsupported (9) or HarnessFailure
/// (2, a usage error; 13, transport; a hang killed at the step timeout; a program that does not start), and the run
/// stops at that step.
#[test]
fn ctl_exits_map_to_outcomes() {
    let b = bed(Faults::default());
    let nv = Nvstxctl::new("ctl-exits");
    let sc = Scenario::parse(CTL_SCENARIO).unwrap();
    for (code, outcome, result) in [
        ("4", Outcome::ProductFailure, StepResult::Mismatch),
        ("1", Outcome::ProductFailure, StepResult::Mismatch),
        ("9", Outcome::Unsupported, StepResult::Unsupported),
        ("2", Outcome::HarnessFailure, StepResult::CtlFailed),
        ("13", Outcome::HarnessFailure, StepResult::NotReached),
    ] {
        nv.clear();
        nv.set("exit", code);
        let o =
            b.rt.block_on(run::run(&sc, &b.ep, &ctl_opts(Some(&nv), NODE_VALUE)));
        assert_eq!(o.record.outcome, outcome, "exit {code}: {:?}", o.steps);
        let d = o.deciding_step().unwrap();
        assert_eq!((d.step, d.result), (1, result), "exit {code}");
        assert_eq!(nv.log().len(), 1, "exit {code}: the run stops at the step");
        assert!(o.steps[1..].iter().all(|s| s.result == StepResult::NotRun));
        validated(&o, &format!("ctl-exit-{code}"));
    }
    nv.clear();
    nv.set("hang", "");
    let o = b.rt.block_on(run::run(
        &sc,
        &b.ep,
        &Options {
            step_timeout: Duration::from_secs(2),
            ..ctl_opts(Some(&nv), NODE_VALUE)
        },
    ));
    assert_eq!(o.record.outcome, Outcome::HarnessFailure);
    let d = o.deciding_step().unwrap();
    assert_eq!(d.result, StepResult::CtlFailed);
    assert!(
        d.detail.as_deref().unwrap().contains("did not exit within"),
        "{d:?}"
    );
    assert!(
        o.record
            .harness_failure
            .as_deref()
            .unwrap()
            .starts_with("step 1 (ctl readiness show): nv-stxctl:"),
        "{:?}",
        o.record.harness_failure
    );
    // a program that does not exist: nothing ran, a harness failure, its path in no record
    let missing = nv.dir.join("no-such-nv-stxctl");
    let o = b.rt.block_on(run::run(
        &sc,
        &b.ep,
        &Options {
            nvstxctl: Some(missing),
            ..ctl_opts(Some(&nv), NODE_VALUE)
        },
    ));
    assert_eq!(o.record.outcome, Outcome::HarnessFailure);
    let d = o.deciding_step().unwrap();
    assert_eq!(d.result, StepResult::CtlFailed);
    assert!(
        d.detail.as_deref().unwrap().contains("did not start"),
        "{d:?}"
    );
    let (record, _) = validated(&o, "ctl-missing");
    assert!(!record.to_string().contains(nv.dir.to_str().unwrap()));
}

/// DENY: with no nv-stxctl bound, or a placeholder that fills a target flag, a `/dev/v1` route or a failpoint, or has
/// no value, nothing is run and the run is HarnessFailure (`NotSent`); the detail never holds the filled value.
#[test]
fn no_nvstxctl_or_a_refused_filled_argument_runs_nothing() {
    let b = bed(Faults::default());
    let nv = Nvstxctl::new("ctl-deny");
    let sc = Scenario::parse(CTL_SCENARIO).unwrap();
    let o =
        b.rt.block_on(run::run(&sc, &b.ep, &ctl_opts(None, NODE_VALUE)));
    assert_eq!(o.record.outcome, Outcome::HarnessFailure);
    let d = o.deciding_step().unwrap();
    assert_eq!((d.step, d.result), (1, StepResult::NotSent));
    assert!(
        d.detail
            .as_deref()
            .unwrap()
            .contains("no --nvstxctl is bound")
    );
    assert!(o.record.assertions.is_empty());
    validated(&o, "ctl-unbound");
    for value in [
        "--endpoint",
        "--profile=other",
        "/dev/v1/sessions",
        "io.w6.before_commit",
        "--secret",
    ] {
        let o =
            b.rt.block_on(run::run(&sc, &b.ep, &ctl_opts(Some(&nv), value)));
        assert_eq!(o.record.outcome, Outcome::HarnessFailure, "{value}");
        let d = o.deciding_step().unwrap();
        assert_eq!((d.step, d.result), (2, StepResult::NotSent), "{value}");
        let detail = d.detail.as_deref().unwrap();
        assert!(
            detail.starts_with("ctl argument 1 as filled is refused"),
            "{detail}"
        );
        assert!(!detail.contains(value), "{detail}");
        assert!(
            !o.steps_raw
                .windows(value.len())
                .any(|w| w == value.as_bytes())
        );
    }
    let o = b.rt.block_on(run::run(
        &sc,
        &b.ep,
        &Options {
            vars: BTreeMap::new(),
            ..ctl_opts(Some(&nv), NODE_VALUE)
        },
    ));
    let d = o.deciding_step().unwrap();
    assert_eq!((d.step, d.result), (2, StepResult::NotSent));
    assert_eq!(
        d.detail.as_deref(),
        Some("ctl argument 1: placeholder `{node}` has no value")
    );
    // only the first step's readiness show ran, once per run that reached it
    assert!(nv.log().iter().all(|l| l.starts_with("readiness show")));
}

// A scenario with no S3 step (WP-D4-02 task 3, the fsp01 tier-B dry run over a card that serves no S3): it runs with
// no S3 binding and probes its management endpoint (`mgmt-endpoint-reachable`). PRESERVE: the reachable stub gives
// `Pass` with the probe recorded and a `mgmt-endpoint` topology; a scenario with S3 steps keeps requiring its S3
// flags. DENY: a closed management port is `NoData` with no step run; a listed probe with nothing bound for it, and an
// S3 flag that would bind nothing, are refused before anything is sent.

const MGMT_ONLY: &str = r#"schema  = "nv-stx.scenario.v1"
code    = "mgt"
name    = "readiness-only"
seed    = 20261117
purpose = "the management endpoint answers readiness, with no S3 endpoint at all"

[health]
probes = ["mgmt-endpoint-reachable"]

[[step]]
id     = "readiness"
op     = "mgmt"
method = "GET"
path   = "/v1/readiness"
expect = { status = 200 }
"#;

const MGMT_ONLY_EXAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/dep/agent-cycle-dry-run/scenario.toml"
);

#[test]
fn a_mgmt_only_scenario_runs_without_s3_and_records_its_mgmt_probe() {
    let b = bed(Faults::default());
    let (stub, ca, binding, _) = mgmt_stub(&b, MgmtFaults::default());
    let sc = Scenario::parse(MGMT_ONLY).unwrap();
    assert!(!sc.has_s3_step());
    let o =
        b.rt.block_on(run::run_mgmt_only(&sc, &mgmt_opts(&binding, &[])))
            .unwrap();
    assert_eq!(o.record.outcome, Outcome::Pass, "{:?}", o.steps);
    for list in [&o.record.health_pre, &o.record.health_post] {
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "mgmt-endpoint-reachable");
        assert!(matches!(list[0].result, ProbeResult::Healthy {}));
    }
    // the topology names the management endpoint, never an S3 endpoint the run never had
    assert_eq!(o.record.topology.len(), 1);
    assert_eq!(
        (
            o.record.topology[0].card.as_str(),
            o.record.topology[0].role.as_str()
        ),
        ("mgmt-endpoint", "mgmt-endpoint")
    );
    assert!(o.cleanup.is_empty(), "no S3 key, nothing to clean up");
    assert_eq!(raw_steps(&o)["endpoint"], serde_json::Value::Null);
    assert_eq!(stub.log.lock().unwrap().len(), 1, "only the GET was sent");
    assert!(
        b.double.log.lock().unwrap().is_empty(),
        "nothing reached S3"
    );
    let (v, _) = validated(&o, "mgmt-only");
    assert_eq!(v["topology"][0]["card"], "mgmt-endpoint");
    no_mgmt_secret_or_value(&o);

    // per actor: recorded `mgmt-endpoint-reachable:<actor>`
    let with_actor = MGMT_ONLY.replace(
        "[[step]]\nid",
        "[[actor]]\nname = \"a\"\n\n[[step]]\nactor  = \"a\"\nid",
    );
    let sc_a = Scenario::parse(&with_actor).unwrap();
    let opts_a = Options {
        mgmt: vec![run::MgmtBinding {
            actor: Some("a".into()),
            client: binding.client.clone(),
        }],
        ..opts()
    };
    let o = b.rt.block_on(run::run_mgmt_only(&sc_a, &opts_a)).unwrap();
    assert_eq!(o.record.outcome, Outcome::Pass, "{:?}", o.steps);
    assert_eq!(o.record.health_pre[0].name, "mgmt-endpoint-reachable:a");

    // DENY: the management endpoint down is NoData, and no step runs
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let down = run::MgmtBinding {
        actor: None,
        client: Arc::new(nv_stx_scenarios::mgmt::HttpsClient::new(
            nv_stx_scenarios::mgmt::Endpoint::parse(&format!("https://localhost:{port}")).unwrap(),
            tls::client(vec![ca]).unwrap(),
            nv_stx_scenarios::mgmt::Secret::new(MGMT_TOKEN.into()).unwrap(),
        )),
    };
    let sent = stub.log.lock().unwrap().len();
    let o =
        b.rt.block_on(run::run_mgmt_only(&sc, &mgmt_opts(&down, &[])))
            .unwrap();
    assert_eq!(o.record.outcome, Outcome::NoData);
    assert!(matches!(
        o.record.health_pre[0].result,
        ProbeResult::Unreachable { .. }
    ));
    assert_eq!(results(&o), [StepResult::NotRun]);
    assert!(o.record.assertions.is_empty());
    assert_eq!(stub.log.lock().unwrap().len(), sent, "nothing was sent");
    let (_, verdict) = validated(&o, "mgmt-only-down");
    assert!(
        verdict
            .no_data_reasons
            .iter()
            .any(|r| r.contains("pre-run probe mgmt-endpoint-reachable")),
        "{:?}",
        verdict.no_data_reasons
    );

    // DENY: refused before anything is sent: an S3 step, `s3-endpoint-reachable` and an unbound mgmt probe
    let e =
        b.rt.block_on(run::run_mgmt_only(&shipped(), &opts()))
            .err()
            .unwrap();
    assert!(e.contains("is an S3 step"), "{e}");
    let s3_probe = Scenario::parse(
        &MGMT_ONLY.replace("\"mgmt-endpoint-reachable\"", "\"s3-endpoint-reachable\""),
    )
    .unwrap();
    let e =
        b.rt.block_on(run::run_mgmt_only(&s3_probe, &mgmt_opts(&binding, &[])))
            .err()
            .unwrap();
    assert!(e.contains("lists s3-endpoint-reachable"), "{e}");
    let e = run::check_probes(&sc, false, &[]).unwrap_err();
    assert!(e.contains("lists mgmt-endpoint-reachable"), "{e}");
    assert_eq!(
        stub.log.lock().unwrap().len(),
        sent,
        "the refusals sent nothing"
    );
}

#[test]
fn the_cli_runs_a_mgmt_only_scenario_without_s3_flags() {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let b = bed(Faults::default());
    let (stub, mgmt_ca, _, url) = mgmt_stub(&b, MgmtFaults::default());
    let dir = scratch("cli-mgmt-only");
    let write_sc = |code: &str, name: &str, text: &str| {
        let d = dir.join(code).join(name);
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("scenario.toml");
        std::fs::write(&f, text).unwrap();
        f
    };
    let sc_file = write_sc("mgt", "readiness-only", MGMT_ONLY);
    let s3_probe = write_sc(
        "mgt",
        "s3-probe",
        &MGMT_ONLY
            .replace("readiness-only", "s3-probe")
            .replace("\"mgmt-endpoint-reachable\"", "\"s3-endpoint-reachable\""),
    );
    // a mgmt probe and no mgmt step: only the probe needs --mgmt
    let probe_only = write_sc(
        "mgt",
        "probe-only",
        &format!(
            "{}[[step]]\nop = \"wait\"\nms = 1\n",
            MGMT_ONLY
                .replace("readiness-only", "probe-only")
                .split("[[step]]")
                .next()
                .unwrap()
        ),
    );
    let ca = dir.join("ca.pem");
    std::fs::write(
        &ca,
        pem("CERTIFICATE", &b.ca) + &pem("CERTIFICATE", &mgmt_ca),
    )
    .unwrap();
    let private = |name: &str, text: &str| {
        let p = dir.join(name);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
        p
    };
    let creds = private(
        "creds",
        &format!("access_key_id={ACCESS_KEY}\nsecret_access_key={SECRET}\n"),
    );
    let token = private("token", &format!("{MGMT_TOKEN}\n"));
    let bind = ["--mgmt".to_owned(), format!("{url},{}", token.display())];
    let cli = |file: &Path, out: &str, extra: &[String]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_nv-stx-scenarios"))
            .args(["scenario", "run"])
            .arg(file)
            .arg("--ca")
            .arg(&ca)
            .args(["--level", "unit", "--source-revision", REVISION])
            .arg("--out")
            .arg(dir.join(out))
            .args(extra)
            .output()
            .unwrap()
    };
    let o = cli(&sc_file, "out", &bind);
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("scenario mgt/readiness-only: Pass; record"),
        "{stdout}"
    );
    let rec: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("out").join(run::RECORD_FILE)).unwrap())
            .unwrap();
    assert_eq!(rec["health_pre"][0]["name"], "mgmt-endpoint-reachable");
    assert_eq!(rec["health_post"][0]["name"], "mgmt-endpoint-reachable");
    assert_eq!(rec["topology"][0]["role"], "mgmt-endpoint");
    let sent = stub.log.lock().unwrap().len();
    assert_eq!(sent, 1);
    let refused = |file: &Path, out: &str, extra: &[String], why: &str| {
        let o = cli(file, out, extra);
        let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
        assert_eq!(o.status.code(), Some(2), "{why}: {stderr}");
        assert!(stderr.contains(why), "expected `{why}`: {stderr}");
        assert!(!stderr.contains(MGMT_TOKEN));
        assert!(!dir.join(out).exists(), "{why}: no record was written");
    };
    // DENY: mgmt-endpoint-reachable with no --mgmt is a usage error
    refused(
        &probe_only,
        "no-mgmt",
        &[],
        "lists mgmt-endpoint-reachable but no management endpoint is bound",
    );
    // DENY: s3-endpoint-reachable with no S3 binding is refused
    refused(
        &s3_probe,
        "s3-probe",
        &bind,
        "lists s3-endpoint-reachable but no S3 endpoint is bound",
    );
    // DENY: an S3 flag that would bind nothing, with no --endpoint, is refused as unused
    for (flag, value) in [
        ("--bucket", "scen".to_owned()),
        ("--creds", creds.display().to_string()),
        ("--host", "localhost".to_owned()),
        ("--region", "us-east-1".to_owned()),
    ] {
        let mut extra = bind.to_vec();
        extra.extend([flag.to_owned(), value]);
        refused(
            &sc_file,
            &format!("unused{flag}"),
            &extra,
            &format!("{flag} is unused"),
        );
    }
    // PRESERVE: a scenario with S3 steps still requires --endpoint, --creds and --bucket
    let s3 = |omit: &str| -> Vec<String> {
        [
            ("--endpoint", b.ep.addr.to_string()),
            ("--host", "localhost".to_owned()),
            ("--creds", creds.display().to_string()),
            ("--bucket", "scen".to_owned()),
        ]
        .into_iter()
        .filter(|(f, _)| *f != omit)
        .flat_map(|(f, v)| [f.to_owned(), v])
        .collect()
    };
    for flag in ["--endpoint", "--creds", "--bucket"] {
        refused(
            Path::new(SHIPPED),
            &format!("s3-without{flag}"),
            &s3(flag),
            &format!("{flag} is required"),
        );
    }
    assert!(
        b.double.log.lock().unwrap().is_empty(),
        "the refused runs sent nothing to S3"
    );
    assert_eq!(
        stub.log.lock().unwrap().len(),
        sent,
        "the refused runs sent nothing"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_mgmt_only_example_loads_and_dry_runs_through_the_cli() {
    use nv_stx_scenarios::scenario::{Class, Op, Probe};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let sc = Scenario::load(Path::new(MGMT_ONLY_EXAMPLE)).unwrap();
    assert_eq!(sc.class, Some(Class::TierB));
    assert_eq!(sc.health.probes, [Probe::MgmtEndpointReachable]);
    assert!(!sc.has_s3_step());
    assert_eq!(
        sc.steps.iter().map(|s| s.op).collect::<Vec<_>>(),
        [
            Op::Mgmt,
            Op::Ctl,
            Op::Fault,
            Op::Wait,
            Op::Fault,
            Op::Wait,
            Op::Mgmt
        ]
    );
    let b = bed(Faults::default());
    let (stub, mgmt_ca, _, url) = mgmt_stub(&b, MgmtFaults::default());
    let ctl = Ctl::new("cli-mgmt-only-ctl", "running");
    let nv = Nvstxctl::new("cli-mgmt-only-nv");
    let dir = scratch("cli-mgmt-only-example");
    let sc_dir = dir.join("dep").join("agent-cycle-dry-run");
    std::fs::create_dir_all(&sc_dir).unwrap();
    let sc_file = sc_dir.join("scenario.toml");
    let text = std::fs::read_to_string(MGMT_ONLY_EXAMPLE)
        .unwrap()
        .replace("ms = 5000", "ms = 1")
        .replace("ms = 15000", "ms = 1");
    std::fs::write(&sc_file, text).unwrap();
    // the management CA only: there is no S3 endpoint
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, pem("CERTIFICATE", &mgmt_ca)).unwrap();
    let token = dir.join("token");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&token)
        .unwrap()
        .write_all(format!("{MGMT_TOKEN}\n").as_bytes())
        .unwrap();
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_nv-stx-scenarios"))
        .args(["scenario", "run"])
        .arg(&sc_file)
        .arg("--ca")
        .arg(&ca)
        .arg("--mgmt")
        .arg(format!("{url},{}", token.display()))
        .arg("--fault-controller")
        .arg(&ctl.path)
        .arg("--dry-run-faults")
        .arg("--nvstxctl")
        .arg(&nv.path)
        .args(["--nvstxctl-arg", "--profile", "--nvstxctl-arg", NV_PROFILE])
        .args(["--level", "unit", "--source-revision", REVISION])
        .arg("--out")
        .arg(dir.join("dry"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(3), "{stdout}{stderr}");
    assert!(
        stdout.contains("scenario dep/agent-cycle-dry-run: HarnessFailure (step 3 fault"),
        "{stdout}"
    );
    assert!(stdout.contains("DryRun"), "{stdout}");
    assert!(!stdout.contains(MGMT_TOKEN) && !stderr.contains(MGMT_TOKEN));
    // every precheck ran, nothing fired
    let status = "status os-service nv-stx-agent.service".to_owned();
    assert_eq!(ctl.log(), [status.clone(), status]);
    assert_eq!(ctl.state(), "running");
    assert_eq!(nv.log(), [format!("readiness show --profile {NV_PROFILE}")]);
    assert_eq!(stub.log.lock().unwrap().len(), 2, "both readiness GETs ran");
    assert!(
        b.double.log.lock().unwrap().is_empty(),
        "nothing reached S3"
    );
    let rec_v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("dry").join(run::RECORD_FILE)).unwrap())
            .unwrap();
    let rec = evidence::parse(&rec_v).unwrap();
    assert!(evidence::validate(&rec).is_valid());
    schema_check(&rec_v);
    assert_eq!(rec.outcome, Outcome::HarnessFailure);
    assert_eq!(rec.labels, [run::FAULT_DRY_RUN_LABEL]);
    assert!(rec.fault_injection.is_none(), "no fault happened");
    assert!(
        rec.harness_failure
            .as_deref()
            .unwrap()
            .starts_with("dry run (--dry-run-faults): 2 fault step(s) prechecked and never fired"),
        "{:?}",
        rec.harness_failure
    );
    assert_eq!(rec.health_pre[0].name, "mgmt-endpoint-reachable");
    assert_eq!(rec.topology[0].card, "mgmt-endpoint");
    assert_eq!(rec.assertions.len(), 3, "two GETs and the ctl step");
    assert!(rec.assertions.iter().all(|a| a.passed));
    let raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("dry").join(run::STEPS_RAW)).unwrap())
            .unwrap();
    assert_eq!(raw["fault_dry_run"], true);
    assert_eq!(raw["cleanup"], serde_json::json!([]));
    for f in [run::RECORD_FILE, run::STEPS_RAW] {
        let text = std::fs::read_to_string(dir.join("dry").join(f)).unwrap();
        assert!(
            !text.contains(MGMT_TOKEN) && !text.contains(NV_PROFILE),
            "{f}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// S3.3: a put's `meta` and the shipped required-gate scenario `ext/receipts-required-gates`, against the double with a
// required put gate (`Faults::require_meta`) and the management stub's #2581-shaped install and bind.

const GATE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/ext/receipts-required-gates/scenario.toml"
);
const RELEASE: &str = "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const GATE_VARS: [(&str, &str); 4] = [
    ("tenant_id", "t1"),
    ("namespace_id", "ns_01h00000000000000000000035"),
    ("bucket_id", "bk_01h00000000000000000000035"),
    ("release_digest", RELEASE),
];
const ALLOWED: &str = "scenarios/ext/receipts-required-gates/allowed-1";
const DENIED: &str = "scenarios/ext/receipts-required-gates/denied-1";

fn gate_double() -> Faults {
    Faults {
        require_meta: Some("dataset-id"),
        ..Faults::default()
    }
}

/// The management stub whose bind answers `effective_state` = `state` (`None`: #2581's body without it).
fn bind_state(state: Option<&'static str>) -> MgmtFaults {
    MgmtFaults {
        effective_state: state,
        ..MgmtFaults::default()
    }
}

/// The independent check of the wire: the request's `Authorization` is re-derived from the headers the double
/// RECEIVED, the ones its `SignedHeaders` names, with the AWS-vector-checked signer and the shared secret. A header
/// sent but not signed, or signed with another value than sent, does not reproduce it.
fn wire_signature_holds(method: &str, target: &str, h: &[(String, String)]) -> bool {
    use nv_stx_scenarios::sigv4::{Payload, Request, SigningParams, UriMode, sign};
    let (Some(auth), Some(date)) = (
        http1::header(h, "authorization"),
        http1::header(h, "x-amz-date"),
    ) else {
        return false;
    };
    if http1::header(h, "x-amz-content-sha256") != Some("UNSIGNED-PAYLOAD") {
        return false;
    }
    let names: Vec<&str> = auth
        .split("SignedHeaders=")
        .nth(1)
        .and_then(|r| r.split(',').next())
        .unwrap_or_default()
        .split(';')
        .collect();
    // `sign` adds and signs x-amz-date and x-amz-content-sha256 itself
    let signed: Vec<(String, String)> = h
        .iter()
        .filter(|(k, _)| {
            names.contains(&k.as_str()) && k != "x-amz-date" && k != "x-amz-content-sha256"
        })
        .cloned()
        .collect();
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let s = sign(
        &Request {
            method,
            path,
            query,
            headers: &signed,
            payload: Payload::Unsigned,
        },
        &SigningParams {
            region: "us-east-1",
            service: "s3",
            amz_date: date,
            uri_mode: UriMode::S3,
            content_sha256_header: true,
            omit_session_token: false,
        },
        &Credentials::new(ACCESS_KEY, SECRET),
    )
    .unwrap();
    s.authorization_header == auth
}

/// The double's received PUT of `key`: its headers.
fn received_put(b: &Bed, key: &str) -> Vec<(String, String)> {
    let target = format!("/scen/{key}");
    b.double
        .heads
        .lock()
        .unwrap()
        .iter()
        .find(|r| r.method == "PUT" && r.target == target)
        .map(|r| r.headers.clone())
        .unwrap()
}

/// ALLOW: a put's `meta` reaches the server as signed `x-amz-meta-*` headers (the wire signature reproduces from the
/// received headers), the body is the seeded bytes (the GET is `same-as-put`), and `steps.json.raw` names the keys,
/// never a value. DENY: the same request with a meta header changed on the wire no longer verifies.
#[test]
fn put_meta_is_sent_signed_and_recorded_by_name_only() {
    let sc = Scenario::parse(
        r#"
schema  = "nv-stx.scenario.v1"
code    = "ext"
name    = "meta"
seed    = 7
purpose = "p"

[health]
probes = ["s3-endpoint-reachable"]

[[step]]
op   = "put"
key  = "m/object-1"
size = 70000
meta = { dataset-id = "{ds}", classification = "internal-value-x" }

[[step]]
op     = "get"
key    = "m/object-1"
expect = { status = 200, body = "same-as-put" }

[[step]]
op     = "delete"
key    = "m/object-1"
"#,
    )
    .unwrap();
    let b = bed(Faults::default());
    let o = b.rt.block_on(run::run(
        &sc,
        &b.ep,
        &Options {
            vars: [("ds".to_owned(), "dataset-value-y".to_owned())].into(),
            ..opts()
        },
    ));
    assert_eq!(o.record.outcome, Outcome::Pass, "{:#?}", o.steps);
    let h = received_put(&b, "m/object-1");
    assert_eq!(
        http1::header(&h, "x-amz-meta-dataset-id"),
        Some("dataset-value-y")
    );
    assert_eq!(
        http1::header(&h, "x-amz-meta-classification"),
        Some("internal-value-x")
    );
    let auth = http1::header(&h, "authorization").unwrap();
    let signed: Vec<&str> = auth
        .split("SignedHeaders=")
        .nth(1)
        .and_then(|r| r.split(',').next())
        .unwrap()
        .split(';')
        .collect();
    for name in ["x-amz-meta-classification", "x-amz-meta-dataset-id"] {
        assert!(signed.contains(&name), "{name} not signed: {auth}");
    }
    assert!(wire_signature_holds("PUT", "/scen/m/object-1", &h));
    let mut tampered = h.clone();
    for (k, v) in &mut tampered {
        if k == "x-amz-meta-dataset-id" {
            *v = "ds-other".to_owned();
        }
    }
    assert!(!wire_signature_holds("PUT", "/scen/m/object-1", &tampered));
    assert_eq!(o.steps[0].meta, ["classification", "dataset-id"]);
    let raw: serde_json::Value = serde_json::from_slice(&o.steps_raw).unwrap();
    assert_eq!(
        raw["steps"][0]["meta"],
        serde_json::json!(["classification", "dataset-id"])
    );
    let text = String::from_utf8(o.steps_raw.clone()).unwrap();
    for v in ["dataset-value-y", "internal-value-x"] {
        assert!(!text.contains(v), "a meta value reached steps.json.raw");
    }
    // PRESERVE: a step without meta records no `meta` and sends no x-amz-meta-*
    assert!(raw["steps"][1].get("meta").is_none(), "{raw}");
    let heads = b.double.heads.lock().unwrap().clone();
    let get = heads.iter().find(|r| r.method == "GET").unwrap();
    assert!(
        !get.headers
            .iter()
            .any(|(k, _)| k.starts_with("x-amz-meta-"))
    );
    let (v, _) = validated(&o, "meta");
    assert!(
        !serde_json::to_string(&v)
            .unwrap()
            .contains("dataset-value-y")
    );
}

/// The shipped scenario: ALLOW (PRESERVE) against a gate that refuses a PUT without `dataset-id` and a bind answering
/// `effective_state` "active": Pass, the install's and bind's #2581 shapes sent, the allowed PUT signed with its three
/// meta headers, the denied one refused by `AccessDenied` and never stored, and nothing left behind.
#[test]
fn the_required_gate_scenario_passes_against_a_required_gate() {
    let sc = Scenario::load(Path::new(GATE)).unwrap();
    let b = bed(gate_double());
    let (stub, _, binding, _) = mgmt_stub(&b, bind_state(Some("active")));
    let o =
        b.rt.block_on(run::run(&sc, &b.ep, &mgmt_opts(&binding, &GATE_VARS)));
    assert_eq!(o.record.outcome, Outcome::Pass, "{:#?}", o.steps);
    let observed: Vec<Option<u16>> = o.steps.iter().map(|s| s.observed_status).collect();
    assert_eq!(observed, [201, 201, 200, 200, 403, 404, 204].map(Some));
    let log = stub.log.lock().unwrap().clone();
    assert_eq!(
        log.iter()
            .map(|q| format!("{} {}", q.method, q.target))
            .collect::<Vec<_>>(),
        [
            "POST /v1/tenants/t1/plugin-installations",
            "POST /v1/namespaces/ns_01h00000000000000000000035/buckets/bk_01h00000000000000000000035/plugin-bindings",
        ]
    );
    assert_eq!(
        log[0].body,
        Some(serde_json::json!({
            "release_digest": RELEASE,
            "allowed_hooks": ["put.admit", "object.pre-publish"],
            "automatic_bucket_activation": false,
        }))
    );
    assert_eq!(
        log[1].body,
        Some(serde_json::json!({
            "installation_id": "in_1",
            "release_digest": RELEASE,
            "subscriptions": [{ "hook": "put.admit", "mode": "sync", "required": true, "deadline_ms": 2000 }],
        }))
    );
    assert!(log.iter().all(|q| q.if_match.is_none()));
    for (q, prefix) in log.iter().zip(["s33-install-", "s33-bind-"]) {
        let k = q.idempotency_key.as_deref().unwrap();
        // SEAM-20 INV-ERR-24: §3.16 key is 16-128 of [A-Za-z0-9._~-]
        assert!(
            k.starts_with(prefix) && (16..=128).contains(&k.len()),
            "{k}"
        );
        assert!(
            k.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._~-".contains(&c))
        );
    }
    assert_eq!(o.steps[0].saved, ["installation_id"]);
    assert_eq!(o.steps[1].saved, ["binding_id"]);
    assert!(o.record.harness_failure.is_none());
    let allowed = received_put(&b, ALLOWED);
    for (k, v) in [
        ("x-amz-meta-dataset-id", "ds-7"),
        ("x-amz-meta-classification", "internal"),
        ("x-amz-meta-record-count", "42"),
    ] {
        assert_eq!(http1::header(&allowed, k), Some(v));
    }
    assert!(wire_signature_holds(
        "PUT",
        &format!("/scen/{ALLOWED}"),
        &allowed
    ));
    let denied = received_put(&b, DENIED);
    assert_eq!(http1::header(&denied, "x-amz-meta-dataset-id"), None);
    assert_eq!(
        http1::header(&denied, "x-amz-meta-classification"),
        Some("public")
    );
    assert!(wire_signature_holds(
        "PUT",
        &format!("/scen/{DENIED}"),
        &denied
    ));
    let neg = o
        .record
        .assertions
        .iter()
        .find(|a| a.id == "put-denied")
        .unwrap();
    assert_eq!(neg.polarity, evidence::Polarity::Negative);
    assert_eq!(
        (neg.expected_guard.as_deref(), neg.observed_guard.as_deref()),
        (Some("AccessDenied"), Some("AccessDenied"))
    );
    assert_eq!(neg.paired_positive.as_deref(), Some("put-allowed"));
    assert_eq!(
        neg.falsified_by,
        Some(evidence::Falsification::DeliberateOmission)
    );
    assert!(neg.passed);
    assert!(b.double.objects.lock().unwrap().is_empty());
    assert!(o.cleanup.is_empty(), "{:?}", o.cleanup);
    let raw = String::from_utf8(o.steps_raw.clone()).unwrap();
    assert!(!raw.contains("ds-7") && !raw.contains(RELEASE) && !raw.contains("in_1"));
    let (_, verdict) = validated(&o, "gate-pass");
    assert!(verdict.no_data_reasons.is_empty(), "{verdict:?}");
}

/// DENY: with no gate (the binding not enforced), the shipped scenario's denied PUT is accepted: a failed negative
/// assertion observed accepted, `ProductFailure` (never NO DATA), stopped there; cleanup deletes both keys this run
/// wrote.
#[test]
fn the_required_gate_scenario_fails_when_the_gate_admits_the_omission() {
    let sc = Scenario::load(Path::new(GATE)).unwrap();
    let b = bed(Faults::default());
    let (_, _, binding, _) = mgmt_stub(&b, bind_state(Some("active")));
    let o =
        b.rt.block_on(run::run(&sc, &b.ep, &mgmt_opts(&binding, &GATE_VARS)));
    assert_eq!(o.record.outcome, Outcome::ProductFailure, "{:#?}", o.steps);
    let d = o.deciding_step().unwrap();
    assert_eq!(
        (d.id.as_deref(), d.result, d.observed_status),
        (Some("put-denied"), StepResult::Mismatch, Some(200))
    );
    let neg = o
        .record
        .assertions
        .iter()
        .find(|a| a.id == "put-denied")
        .unwrap();
    assert_eq!(
        neg.observed_guard.as_deref(),
        Some(evidence::OBSERVED_ACCEPTED)
    );
    assert!(!neg.passed);
    let mut cleaned: Vec<&str> = o.cleanup.iter().map(|c| c.key.as_str()).collect();
    cleaned.sort_unstable();
    assert_eq!(cleaned, [ALLOWED, DENIED]);
    assert!(o.cleanup.iter().all(|c| c.deleted));
    let (_, verdict) = validated(&o, "gate-accepted");
    assert!(verdict.no_data_reasons.is_empty(), "{verdict:?}");
}

/// The shipped scenario against a bind answering `state` (`None`: no `effective_state`): the run stops at the bind
/// (step 2) as HarnessFailure naming `reason`, every later step not run, and the S3 double served ZERO requests (its
/// probes only connect); nothing to clean up. Returns the record's `harness_failure`.
fn gate_stops_at_the_bind(state: Option<&'static str>, tag: &str) -> String {
    let sc = Scenario::load(Path::new(GATE)).unwrap();
    let b = bed(gate_double());
    let (stub, _, binding, _) = mgmt_stub(&b, bind_state(state));
    let o =
        b.rt.block_on(run::run(&sc, &b.ep, &mgmt_opts(&binding, &GATE_VARS)));
    assert_eq!(o.record.outcome, Outcome::HarnessFailure, "{:#?}", o.steps);
    assert_eq!(
        results(&o),
        [
            StepResult::AsExpected,
            StepResult::PreconditionFailed,
            StepResult::NotRun,
            StepResult::NotRun,
            StepResult::NotRun,
            StepResult::NotRun,
            StepResult::NotRun,
        ]
    );
    let d = o.deciding_step().unwrap();
    assert_eq!(
        (d.id.as_deref(), d.observed_status),
        (Some("bind"), Some(201))
    );
    assert!(
        b.double.log.lock().unwrap().is_empty(),
        "an S3 request was sent after the precondition failed"
    );
    assert!(b.double.heads.lock().unwrap().is_empty());
    assert_eq!(stub.log.lock().unwrap().len(), 2, "install and bind only");
    assert!(o.cleanup.is_empty());
    // the install's assertion only: the bind records none, the rest never ran
    let ids: Vec<&str> = o.record.assertions.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, ["install"]);
    let why = o.record.harness_failure.clone().unwrap();
    assert!(
        why.starts_with("step 2 (mgmt /v1/namespaces/{namespace_id}/buckets/{bucket_id}/plugin-bindings): precondition not met"),
        "{why}"
    );
    let (_, verdict) = validated(&o, tag);
    assert!(verdict.is_valid());
    why
}

/// DENY: a Pending binding (its release not staged) is a setup problem, never a product failure: HarnessFailure with
/// the scenario's reason, and no S3 request.
#[test]
fn a_pending_binding_stops_the_gate_scenario_as_a_harness_failure() {
    let why = gate_stops_at_the_bind(Some("pending"), "gate-pending");
    assert!(
        why.contains(
            "binding not active (pending: staged release != CP-007 digest): precondition `/effective_state` is \
             not the required value"
        ),
        "{why}"
    );
}

/// DENY: any state but active stops the run the same way (a suspended binding).
#[test]
fn a_suspended_binding_stops_the_gate_scenario_as_a_harness_failure() {
    let why = gate_stops_at_the_bind(Some("suspended"), "gate-suspended");
    assert!(why.contains("binding not active"), "{why}");
    assert!(
        !why.contains("suspended"),
        "the observed value reached the record: {why}"
    );
}

/// DENY: a server without nv-stx's effective_state PR (#2581's body, no `effective_state`) never counts as active:
/// HarnessFailure with the `absent` reason, and no S3 request.
#[test]
fn an_absent_effective_state_stops_the_gate_scenario_with_the_absent_reason() {
    let why = gate_stops_at_the_bind(None, "gate-absent");
    assert!(
        why.contains(
            "effective_state absent: server lacks the effective_state PR (#2919): precondition `/effective_state` \
             is absent"
        ),
        "{why}"
    );
    assert!(!why.contains("binding not active"), "{why}");
}

// A fault step's in-flight request (S5.10; `io/storage-restart-mid-io`): the driver holds an S3 request in flight
// across the fault. DENY: a put or get the double completes across the stop fails its `-inflight` assertion and the run
// is ProductFailure (the run still goes on and restores the target). PRESERVE: a put or get the double's stop breaks
// passes. The fault fires only at `fire_after_bytes`, with the body paused there until it fired; a dry run never
// starts the request; a request that ends before its mark fires nothing.

const MID_IO_TEMPLATE: &str = r#"schema = "nv-stx.scenario.v1"
class = "tier-b"
code = "io"
name = "t"
seed = 7
purpose = "p"
[health]
probes = ["s3-endpoint-reachable"]
[[step]]
id = "put-large"
op = "put"
key = "large"
size = 262144
[[step]]
id = "head-large"
op = "head"
key = "large"
[[step]]
id = "stop-mid"
op = "fault"
controller = "os-service"
target = "nv-stx-storage.service"
action = "stop"
positive_precheck = { step = "head-large", state = "running" }
inflight = INFLIGHT
[[step]]
id = "start"
op = "fault"
controller = "os-service"
target = "nv-stx-storage.service"
action = "start"
positive_precheck = { step = "head-large", state = "stopped" }
[[step]]
id = "get-large-after"
op = "get"
key = "large"
expect = { status = 200, body = "same-as-put" }
[[step]]
op = "delete"
key = "large"
expect = { status = 204 }
"#;
const MID_PUT: &str = r#"{ op = "put", key = "mid", size = 262144, fire_after_bytes = 65536 }"#;
const MID_GET: &str = r#"{ op = "get", key = "large", fire_after_bytes = 65536 }"#;

fn mid_io(inflight: &str) -> Scenario {
    Scenario::parse(&MID_IO_TEMPLATE.replace("INFLIGHT", inflight)).unwrap()
}

fn mid_io_opts(ctl: &Ctl, dry_run: bool) -> Options {
    Options {
        fault_controller: Some(ctl.path.clone()),
        dry_run_faults: dry_run,
        ..opts()
    }
}

/// The in-flight double bound to `ctl`'s state.
fn mid_io_bed(ctl: &Ctl) -> Bed {
    let dir: &'static str = Box::leak(ctl.dir.to_str().unwrap().to_owned().into_boxed_str());
    bed(Faults {
        ctl_dir: Some(dir),
        ..Faults::default()
    })
}

fn inflight_assertion(o: &RunOutput) -> Option<bool> {
    o.record
        .assertions
        .iter()
        .find(|a| a.id == "stop-mid-inflight")
        .map(|a| a.passed)
}

#[test]
fn an_inflight_put_the_double_completes_fails_its_assertion() {
    let b = bed(Faults::default());
    let ctl = Ctl::new("inflight-put-done", "running");
    let o =
        b.rt.block_on(run::run(&mid_io(MID_PUT), &b.ep, &mid_io_opts(&ctl, false)));
    assert_eq!(o.record.outcome, Outcome::ProductFailure, "{:?}", o.steps);
    assert_eq!(inflight_assertion(&o), Some(false));
    let f = o.steps[2].inflight.clone().unwrap();
    assert_eq!(
        (f.started, f.bytes_at_fire, f.observed_status, f.result),
        (true, Some(65536), Some(200), StepResult::Mismatch)
    );
    // the run went on after the failed in-flight assertion and restored the target
    assert_eq!(ctl.state(), "running");
    assert!(results(&o).iter().all(|r| *r == StepResult::AsExpected));
    // the acknowledged in-flight put is this run's: cleanup deletes it
    assert!(
        o.cleanup.iter().any(|c| c.key == "mid" && c.deleted),
        "{:?}",
        o.cleanup
    );
    let (_, verdict) = validated(&o, "inflight-put-done");
    assert!(verdict.no_data_reasons.is_empty());
}

#[test]
fn an_inflight_put_broken_by_the_stop_passes_and_fires_only_at_its_mark() {
    let ctl = Ctl::new("inflight-put-cut", "running");
    ctl.flag("slow-stop");
    let b = mid_io_bed(&ctl);
    let o =
        b.rt.block_on(run::run(&mid_io(MID_PUT), &b.ep, &mid_io_opts(&ctl, false)));
    assert_eq!(o.record.outcome, Outcome::Pass, "{:?}", o.steps);
    assert_eq!(inflight_assertion(&o), Some(true));
    let f = o.steps[2].inflight.clone().unwrap();
    assert_eq!(
        (f.started, f.bytes_at_fire, f.observed_status, f.result),
        (true, Some(65536), None, StepResult::AsExpected),
        "{:?}",
        f.detail
    );
    // the double's side: exactly the mark's bytes arrived while the service was up (the body waited for the fault
    // past the controller's 0.3 s stop), the rest only after it, and nothing was stored
    let progress = b.double.put_progress.lock().unwrap().clone();
    let mid: Vec<_> = progress.iter().filter(|p| p.0 == "/scen/mid").collect();
    assert_eq!(
        mid,
        [&("/scen/mid".to_owned(), 65536, 262144)],
        "{progress:?}"
    );
    assert!(!b.double.objects.lock().unwrap().contains_key("mid"));
    assert_eq!(
        ctl.log(),
        [
            line("status"),
            line("stop"),
            line("status"),
            line("status"),
            line("start"),
            line("status")
        ]
    );
    // an unanswered put may have written something: recorded as left, unverified, never deleted
    assert!(
        o.cleanup
            .iter()
            .any(|c| c.key == "mid" && c.unverified && !c.deleted),
        "{:?}",
        o.cleanup
    );
    let raw = raw_steps(&o);
    assert_eq!(raw["steps"][2]["inflight"]["bytes_at_fire"], 65536);
    assert!(raw["steps"][0].get("inflight").is_none(), "additive only");
    validated(&o, "inflight-put-cut");
}

#[test]
fn an_inflight_get_the_double_completes_fails_its_assertion() {
    let b = bed(Faults::default());
    let ctl = Ctl::new("inflight-get-done", "running");
    let o =
        b.rt.block_on(run::run(&mid_io(MID_GET), &b.ep, &mid_io_opts(&ctl, false)));
    assert_eq!(o.record.outcome, Outcome::ProductFailure, "{:?}", o.steps);
    assert_eq!(inflight_assertion(&o), Some(false));
    let f = o.steps[2].inflight.clone().unwrap();
    assert_eq!(
        (f.bytes_at_fire, f.observed_status, f.observed_body_bytes),
        (Some(65536), Some(200), Some(262144))
    );
    validated(&o, "inflight-get-done");
}

#[test]
fn an_inflight_get_answered_200_with_the_wrong_bytes_fails_its_assertion() {
    // pilot HIGH-1: a complete 200 across the fault with a flipped byte is the wrong object (CT-TR-12: no early reuse
    // of a retired buffer), never a pass
    let b = bed(Faults {
        flip_get: true,
        ..Faults::default()
    });
    let ctl = Ctl::new("inflight-get-wrong", "running");
    let o =
        b.rt.block_on(run::run(&mid_io(MID_GET), &b.ep, &mid_io_opts(&ctl, false)));
    assert_eq!(o.record.outcome, Outcome::ProductFailure, "{:?}", o.steps);
    assert_eq!(inflight_assertion(&o), Some(false));
    let f = o.steps[2].inflight.clone().unwrap();
    assert_eq!(
        (f.observed_status, f.observed_body_bytes, f.result),
        (Some(200), Some(262144), StepResult::Mismatch)
    );
    assert!(
        f.detail.as_deref().unwrap_or("").contains("WRONG object"),
        "{:?}",
        f.detail
    );
    validated(&o, "inflight-get-wrong");
}

#[test]
fn an_inflight_get_broken_by_the_stop_passes() {
    let ctl = Ctl::new("inflight-get-cut", "running");
    ctl.flag("stall-get");
    let b = mid_io_bed(&ctl);
    let o =
        b.rt.block_on(run::run(&mid_io(MID_GET), &b.ep, &mid_io_opts(&ctl, false)));
    assert_eq!(o.record.outcome, Outcome::Pass, "{:?}", o.steps);
    assert_eq!(inflight_assertion(&o), Some(true));
    let f = o.steps[2].inflight.clone().unwrap();
    assert_eq!(
        (f.bytes_at_fire, f.result),
        (Some(65536), StepResult::AsExpected)
    );
    assert!(
        f.detail
            .as_deref()
            .unwrap_or("")
            .contains("transport error"),
        "{:?}",
        f.detail
    );
    validated(&o, "inflight-get-cut");
}

#[test]
fn a_dry_run_never_starts_the_inflight_request() {
    let b = bed(Faults::default());
    let ctl = Ctl::new("inflight-dry", "running");
    let o =
        b.rt.block_on(run::run(&mid_io(MID_PUT), &b.ep, &mid_io_opts(&ctl, true)));
    assert_eq!(o.record.outcome, Outcome::HarnessFailure, "{:?}", o.steps);
    let f = o.steps[2].inflight.clone().unwrap();
    assert_eq!(
        (f.started, f.bytes_at_fire, f.result),
        (false, None, StepResult::NotRun)
    );
    assert!(
        !b.double
            .log
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("/mid")),
        "the in-flight put was sent in a dry run"
    );
    assert_eq!(inflight_assertion(&o), None);
    assert!(
        ctl.log().iter().all(|l| l.starts_with("status")),
        "a dry run fired an action"
    );
    validated(&o, "inflight-dry");
}

#[test]
fn an_inflight_request_that_ends_before_its_mark_fires_nothing() {
    let b = bed(Faults::default());
    let ctl = Ctl::new("inflight-early", "running");
    let mut sc = mid_io(MID_GET);
    // a key the double does not hold: answered 404 before any body byte
    sc.steps[2].inflight.as_mut().unwrap().key = "absent".to_owned();
    let o =
        b.rt.block_on(run::run(&sc, &b.ep, &mid_io_opts(&ctl, false)));
    assert_eq!(o.record.outcome, Outcome::HarnessFailure, "{:?}", o.steps);
    assert_eq!(o.steps[2].result, StepResult::InflightEnded);
    assert!(ctl.log().is_empty(), "the controller ran: {:?}", ctl.log());
    assert_eq!(ctl.state(), "running");
    assert_eq!(inflight_assertion(&o), None);
    assert!(
        o.record
            .harness_failure
            .as_deref()
            .unwrap_or("")
            .contains("never in flight"),
        "{:?}",
        o.record.harness_failure
    );
    validated(&o, "inflight-early");
}

// CP-001 / S4.23 T2 (b) P2 (`io/storage-relaunch-on-config-apply`): a mgmt step holds an S3 put in flight across its
// request, and the put is judged "completes or is refused" by a read-back. ALLOW: a put the double completes reads
// back byte-exact (pass); a put the double refuses (503 after the whole body, nothing stored) reads back absent (pass).
// DENY: a completed put whose read-back is not byte-exact fails `<id>-inflight` and the run is ProductFailure. The
// put pauses at its mark until the mgmt request was answered.

const MGMT_MID_IO: &str = r#"schema = "nv-stx.scenario.v1"
class = "tier-b"
code = "io"
name = "t"
seed = 7
purpose = "p"
[health]
probes = ["s3-endpoint-reachable"]
[[step]]
id = "apply"
op = "mgmt"
method = "GET"
path = "/v1/health"
expect = { status = 200 }
inflight = { op = "put", key = "mid", size = 262144, fire_after_bytes = 65536 }
"#;

/// Runs [`MGMT_MID_IO`] over a double with `faults` and the management stub.
fn mgmt_mid_io(faults: Faults) -> (Bed, RunOutput) {
    let b = bed(faults);
    let (_stub, _ca, binding, _url) = mgmt_stub(&b, MgmtFaults::default());
    let o = b.rt.block_on(run::run(
        &Scenario::parse(MGMT_MID_IO).unwrap(),
        &b.ep,
        &Options {
            mgmt: vec![binding],
            ..opts()
        },
    ));
    (b, o)
}

fn mgmt_inflight_assertion(o: &RunOutput) -> Option<bool> {
    o.record
        .assertions
        .iter()
        .find(|a| a.id == "apply-inflight")
        .map(|a| a.passed)
}

#[test]
fn p2_a_mgmt_inflight_put_that_completes_byte_exact_passes() {
    let (b, o) = mgmt_mid_io(Faults::default());
    assert_eq!(o.record.outcome, Outcome::Pass, "{:?}", o.steps);
    assert_eq!(o.steps[0].result, StepResult::AsExpected);
    assert_eq!(mgmt_inflight_assertion(&o), Some(true));
    // the step's own assertion, then the put's
    let ids: Vec<_> = o.record.assertions.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, ["apply", "apply-inflight"]);
    let f = o.steps[0].inflight.clone().unwrap();
    assert_eq!(
        (
            f.started,
            f.bytes_at_fire,
            f.observed_status,
            f.readback_status,
            f.result
        ),
        (
            true,
            Some(65536),
            Some(200),
            Some(200),
            StepResult::AsExpected
        ),
        "{:?}",
        f.detail
    );
    // the double saw the put, then the read-back GET of the same key
    let log = b.double.log.lock().unwrap().clone();
    let put = log.iter().position(|l| l.starts_with("PUT /scen/mid"));
    let get = log.iter().position(|l| l.starts_with("GET /scen/mid"));
    assert!(put.is_some() && get > put, "{log:?}");
    assert!(
        o.cleanup.iter().any(|c| c.key == "mid" && c.deleted),
        "{:?}",
        o.cleanup
    );
    let raw = raw_steps(&o);
    assert_eq!(raw["steps"][0]["inflight"]["readback_status"], 200);
    validated(&o, "p2-mgmt-inflight-done");
}

#[test]
fn p2_a_mgmt_inflight_put_refused_and_absent_passes() {
    let (_b, o) = mgmt_mid_io(Faults {
        fail_put: Some("503 Service Unavailable"),
        ..Faults::default()
    });
    assert_eq!(o.record.outcome, Outcome::Pass, "{:?}", o.steps);
    assert_eq!(mgmt_inflight_assertion(&o), Some(true));
    let f = o.steps[0].inflight.clone().unwrap();
    assert_eq!(
        (f.observed_status, f.readback_status, f.result),
        (Some(503), Some(404), StepResult::AsExpected),
        "{:?}",
        f.detail
    );
    validated(&o, "p2-mgmt-inflight-refused");
}

#[test]
fn p2_a_mgmt_inflight_put_that_reads_back_wrong_fails() {
    let (_b, o) = mgmt_mid_io(Faults {
        flip_get: true,
        ..Faults::default()
    });
    assert_eq!(o.record.outcome, Outcome::ProductFailure, "{:?}", o.steps);
    assert_eq!(mgmt_inflight_assertion(&o), Some(false));
    let f = o.steps[0].inflight.clone().unwrap();
    assert_eq!(
        (f.observed_status, f.readback_status, f.result),
        (Some(200), Some(200), StepResult::Mismatch)
    );
    assert!(
        f.detail.as_deref().unwrap_or("").contains("not byte-exact"),
        "{:?}",
        f.detail
    );
    // the existing fault-step records are unchanged: no read-back field there
    validated(&o, "p2-mgmt-inflight-wrong");
}

// The XO's item 4 on the pilot review (23 Nov 2026). (iii) a third legal end of the mgmt step's put: no 2xx, but it
// reads back byte-exact (committed, then stopped before the answer); a partial or wrong object still fails. (ii) a
// `hold` keeps the put inside its body, trickling, until the node's audit list shows the relaunch. (i) an `audit` step
// proves the relaunch from the audit list; without it the scenario fails.

/// ALLOW (iii): the double stores the whole body and answers 503; the read-back is byte-exact: the put passes.
#[test]
fn p2_xo_iii_a_put_not_acknowledged_but_committed_byte_exact_passes() {
    let (_b, o) = mgmt_mid_io(Faults {
        fail_put_after_commit: Some("503 Service Unavailable"),
        ..Faults::default()
    });
    assert_eq!(o.record.outcome, Outcome::Pass, "{:?}", o.steps);
    assert_eq!(mgmt_inflight_assertion(&o), Some(true));
    let f = o.steps[0].inflight.clone().unwrap();
    assert_eq!(
        (f.observed_status, f.readback_status, f.result),
        (Some(503), Some(200), StepResult::AsExpected),
        "{:?}",
        f.detail
    );
    assert!(
        f.detail.as_deref().unwrap_or("").contains("committed"),
        "{:?}",
        f.detail
    );
    validated(&o, "p2-xo-iii-committed");
}

/// DENY (iii): no 2xx and the read-back is a partial object (half the body), or the wrong bytes: the put fails and
/// the run is ProductFailure.
#[test]
fn p2_xo_iii_deny_a_put_not_acknowledged_that_reads_back_partial_or_wrong_fails() {
    for (case, faults) in [
        (
            "partial",
            Faults {
                fail_put_after_commit: Some("503 Service Unavailable"),
                truncate_put: true,
                ..Faults::default()
            },
        ),
        (
            "wrong bytes",
            Faults {
                fail_put_after_commit: Some("503 Service Unavailable"),
                flip_get: true,
                ..Faults::default()
            },
        ),
    ] {
        let (_b, o) = mgmt_mid_io(faults);
        assert_eq!(
            o.record.outcome,
            Outcome::ProductFailure,
            "{case}: {:?}",
            o.steps
        );
        assert_eq!(mgmt_inflight_assertion(&o), Some(false), "{case}");
        let f = o.steps[0].inflight.clone().unwrap();
        assert_eq!(
            (f.observed_status, f.readback_status, f.result),
            (Some(503), Some(200), StepResult::Mismatch),
            "{case}: {:?}",
            f.detail
        );
        assert!(
            f.detail
                .as_deref()
                .unwrap_or("")
                .contains("partial or wrong object"),
            "{case}: {:?}",
            f.detail
        );
    }
}

/// The mark step, then the mgmt step whose put is held for the relaunch's audit event.
const MGMT_HOLD: &str = r#"schema = "nv-stx.scenario.v1"
class = "tier-b"
code = "io"
name = "t"
seed = 7
purpose = "p"
[health]
probes = ["s3-endpoint-reachable"]
[[step]]
id = "mark"
op = "mgmt"
method = "GET"
path = "/v1/system/audit"
expect = { status = 200 }
audit = { mark = "mark" }
[[step]]
id = "apply"
op = "mgmt"
method = "GET"
path = "/v1/health"
expect = { status = 200 }
inflight = { op = "put", key = "mid", size = 262144, fire_after_bytes = 65536, hold = { kind = "dep.storage.relaunched", result = "succeeded", after = "{mark}", within_ms = WITHIN } }
"#;

/// The step proving the relaunch from the audit list.
const RELAUNCHED_STEP: &str = r#"[[step]]
id = "relaunched"
op = "mgmt"
method = "GET"
path = "/v1/system/audit"
expect = { status = 200 }
audit = { kind = "dep.storage.relaunched", result = "succeeded", after = "{mark}" }
"#;

/// Runs `text` over the S3 double and a management stub with `mgmt`.
fn mgmt_run(text: &str, mgmt: MgmtFaults) -> (Bed, RunOutput) {
    let b = bed(Faults::default());
    let (_stub, _ca, binding, _url) = mgmt_stub(&b, mgmt);
    let o = b.rt.block_on(run::run(
        &Scenario::parse(text).unwrap(),
        &b.ep,
        &Options {
            mgmt: vec![binding],
            ..opts()
        },
    ));
    (b, o)
}

/// ALLOW (ii) and (i): the event shows up only at the sixth audit request (the mark's GET and two pages, then the
/// hold's looks), so the put stays inside its body, trickling, across more than one look; it is released after the
/// event at position 4 (above the mark, 3), completes and reads back byte-exact; the audit step then finds the event.
#[test]
fn p2_xo_ii_a_held_put_trickles_until_the_relaunch_is_in_the_audit_list() {
    let text = format!("{}{RELAUNCHED_STEP}", MGMT_HOLD.replace("WITHIN", "20000"));
    let (_b, o) = mgmt_run(
        &text,
        MgmtFaults {
            audit_relaunch_at: Some(6),
            ..MgmtFaults::default()
        },
    );
    assert_eq!(o.record.outcome, Outcome::Pass, "{:?}", o.steps);
    assert_eq!(o.steps[0].result, StepResult::AsExpected);
    assert_eq!(o.steps[0].detail.as_deref(), Some("marked position 3"));
    let f = o.steps[1].inflight.clone().unwrap();
    assert_eq!(f.result, StepResult::AsExpected, "{:?}", f.detail);
    let held = f.held.clone().unwrap_or_default();
    assert!(
        held.contains("dep.storage.relaunched at position 4"),
        "{held}"
    );
    let at = f.bytes_at_release.unwrap();
    assert!(
        at > 65536 && at < 262144,
        "the put did not trickle while held, or completed: {at}"
    );
    assert_eq!(o.steps[2].result, StepResult::AsExpected);
    assert_eq!(
        o.steps[2].detail.as_deref(),
        Some("dep.storage.relaunched at position 4 (after 3)")
    );
    let ids: Vec<_> = o.record.assertions.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, ["mark", "apply", "apply-inflight", "relaunched"]);
    let raw = raw_steps(&o);
    assert_eq!(raw["steps"][1]["inflight"]["bytes_at_release"], at);
    validated(&o, "p2-xo-ii-held");
}

/// DENY (ii): the event never shows up: the hold releases the put at `within_ms`, the put completes, but its
/// assertion is not a pass (`not-reached`: the put was not shown to span a relaunch).
#[test]
fn p2_xo_ii_deny_a_hold_whose_event_never_comes_is_not_a_pass() {
    let (_b, o) = mgmt_run(&MGMT_HOLD.replace("WITHIN", "1500"), MgmtFaults::default());
    assert_ne!(o.record.outcome, Outcome::Pass, "{:?}", o.steps);
    let f = o.steps[1].inflight.clone().unwrap();
    assert_eq!(f.result, StepResult::NotReached, "{:?}", f.detail);
    assert!(
        f.held
            .as_deref()
            .unwrap_or("")
            .contains("without the event"),
        "{:?}",
        f.held
    );
    assert_eq!(o.record.outcome, Outcome::HarnessFailure, "{:?}", o.steps);
    assert_eq!(o.steps[1].result, StepResult::NotReached);
    assert_ne!(mgmt_inflight_assertion(&o), Some(true));
}

/// DENY (i): no relaunch in the audit list: the audit step is a mismatch and the run is ProductFailure.
#[test]
fn p2_xo_i_deny_no_relaunch_in_the_audit_list_fails_the_scenario() {
    let text = format!(
        "{}{RELAUNCHED_STEP}",
        MGMT_HOLD.split("[[step]]\nid = \"apply\"").next().unwrap()
    );
    let (_b, o) = mgmt_run(&text, MgmtFaults::default());
    assert_eq!(o.record.outcome, Outcome::ProductFailure, "{:?}", o.steps);
    assert_eq!(o.steps[1].result, StepResult::Mismatch);
    assert!(
        o.steps[1]
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("no dep.storage.relaunched (succeeded) event after position 3"),
        "{:?}",
        o.steps[1].detail
    );
}

// ---- S2.19 slice 15 (iii): ctl S3 commands with an actor's connection, negative guards, stdout and save ----------

/// The fake S3 nv-stxctl: logs its argv; call `n` (1-based) prints `out-<n>` on stdout and `err-<n>` on stderr and
/// exits with `exit-<n>` (else 0); `probe` (the readiness check) exits 0 unlogged.
const FAKE_S3_NVSTXCTL: &str = r#"#!/bin/sh
d=$(dirname "$0")
[ "$1" = probe ] && exit 0
printf '%s\n' "$*" >> "$d/log"
n=$(wc -l < "$d/log" | tr -d ' ')
[ -e "$d/out-$n" ] && cat "$d/out-$n"
[ -e "$d/err-$n" ] && cat "$d/err-$n" >&2
[ -e "$d/exit-$n" ] && exit "$(cat "$d/exit-$n")"
exit 0
"#;

/// A subject, a grant ID and a release digest the scenario fills from `--var` or a `save`: values never recorded.
const S15_SUBJECT: &str = "principal:pr_0subjectvalueq9z00000000000";
const S15_GRANT: &str = "gt_0grantvalueq9z0000000000000";
const S15_RELEASE: &str = "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1";

/// Actor a's own show (stdout read back), b's key over a's endpoint refused with a guard, a grant create whose
/// stdout is saved and a revoke that uses it.
const S15_SCENARIO: &str = r#"
schema  = "nv-stx.scenario.v1"
class   = "tier-b"
code    = "s3"
name    = "t"
seed    = 1
purpose = "p"

[health]
probes = ["s3-endpoint-reachable"]

[[actor]]
name = "a"

[[actor]]
name = "b"

[[step]]
id     = "a-show"
op     = "ctl"
actor  = "a"
ctl    = ["s3", "identity-mappings", "show", "--subject", "{subject}"]
expect = { stdout = ["{subject}\tS-1-5-32-544\t"] }

[[step]]
id       = "b-on-a"
op       = "ctl"
actor    = "b"
via      = "a"
ctl      = ["s3", "identity-mappings", "show", "--subject", "{subject}"]
expect   = { exit = 4 }
negative = { paired_positive = "a-show", pairing = "denied-vs-permitted-same-fixture", guard = "InvalidAccessKeyId", falsified_by = "known-invalid" }

[[step]]
id     = "create"
op     = "ctl"
actor  = "a"
ctl    = ["grant", "create", "--bucket", "shared", "--release", "{release}"]
save   = { g = "stdout" }
expect = { stdout = ["gt_"] }

[[step]]
id    = "revoke"
op    = "ctl"
actor = "a"
ctl   = ["grant", "revoke", "--bucket", "shared", "--grant", "{g}"]
"#;

struct FakeS3Ctl {
    dir: PathBuf,
    path: PathBuf,
}

impl FakeS3Ctl {
    fn new(tag: &str) -> FakeS3Ctl {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch(tag);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nv-stxctl");
        std::fs::write(&path, FAKE_S3_NVSTXCTL).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        for _ in 0..200 {
            match std::process::Command::new(&path).arg("probe").status() {
                Ok(s) if s.success() => return FakeS3Ctl { dir, path },
                _ => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        panic!("HARNESS: the fake nv-stxctl never ran");
    }

    fn log(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Call `n` prints `out`, `err` and exits `exit`.
    fn call(&self, n: usize, out: &str, err: &str, exit: i32) {
        std::fs::write(self.dir.join(format!("out-{n}")), out).unwrap();
        std::fs::write(self.dir.join(format!("err-{n}")), err).unwrap();
        std::fs::write(self.dir.join(format!("exit-{n}")), exit.to_string()).unwrap();
    }

    fn clear(&self) {
        for e in std::fs::read_dir(&self.dir).unwrap() {
            let p = e.unwrap().path();
            if p != self.path {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

impl Drop for FakeS3Ctl {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// bed2's actors with credentials files (the fake never reads them: only their paths reach nv-stxctl).
fn s15_actors(actors: &[ActorEndpoint], dir: &Path) -> Vec<ActorEndpoint> {
    actors
        .iter()
        .map(|a| ActorEndpoint {
            endpoint: Endpoint {
                creds_file: Some(dir.join(format!("creds-{}", a.name))),
                ..a.endpoint.clone()
            },
            ..a.clone()
        })
        .collect()
}

fn s15_opts(nv: &FakeS3Ctl) -> Options {
    Options {
        nvstxctl: Some(nv.path.clone()),
        nvstxctl_args: vec!["--profile".to_owned(), NV_PROFILE.to_owned()],
        ca_file: Some(nv.dir.join("ca.pem")),
        vars: [
            ("subject".to_owned(), S15_SUBJECT.to_owned()),
            ("release".to_owned(), S15_RELEASE.to_owned()),
        ]
        .into_iter()
        .collect(),
        ..opts()
    }
}

/// ALLOW (S2.19 slice 15 (iii)): each ctl S3 step with `actor` runs as `<words> <bound args> --endpoint <via's address>
/// --sni <via's name> --ca <the run's CA> --credentials <the actor's file> <step args>`; a's show passes on its stdout
/// line, b's key over a's endpoint is a negative assertion whose guard is the refusal line's S3 `<Code>`, the create's
/// one-token stdout is saved and fills the revoke. The record validates (the negative pairs with a-show), and neither
/// it nor `steps.json.raw` holds stdout, stderr, a filled value, a path or the bound arguments.
#[test]
fn ctl_s3_commands_run_over_the_actors_connection_and_judge_guard_stdout_and_save() {
    let (b, actors) = bed2(Faults::default());
    let nv = FakeS3Ctl::new("s15-allow");
    let actors = s15_actors(&actors, &nv.dir);
    nv.call(
        1,
        &format!("{S15_SUBJECT}\tS-1-5-32-544\t2026-11-22T00:00:00.000Z\t1\n"),
        "",
        0,
    );
    nv.call(
        2,
        "",
        "nv-stxctl: identity-mappings show: HTTP 403, Code InvalidAccessKeyId\n",
        4,
    );
    nv.call(3, &format!("{S15_GRANT}\n"), "", 0);
    let sc = Scenario::parse(S15_SCENARIO).unwrap();
    let o =
        b.rt.block_on(run::run_actors(&sc, &actors, &s15_opts(&nv)))
            .unwrap();
    assert_eq!(o.record.outcome, Outcome::Pass, "{:?}", o.steps);
    let addr = actors[0].endpoint.addr.to_string();
    let ca = nv.dir.join("ca.pem");
    let conn = |who: &str| {
        format!(
            "--endpoint {addr} --sni {HOST_A} --ca {} --credentials {}",
            ca.display(),
            nv.dir.join(format!("creds-{who}")).display()
        )
    };
    assert_eq!(
        nv.log(),
        [
            format!(
                "s3 identity-mappings show --profile {NV_PROFILE} {} --subject {S15_SUBJECT}",
                conn("a")
            ),
            // b's credentials over a's endpoint (via)
            format!(
                "s3 identity-mappings show --profile {NV_PROFILE} {} --subject {S15_SUBJECT}",
                conn("b")
            ),
            format!(
                "grant create --profile {NV_PROFILE} {} --bucket shared --release {S15_RELEASE}",
                conn("a")
            ),
            format!(
                "grant revoke --profile {NV_PROFILE} {} --bucket shared --grant {S15_GRANT}",
                conn("a")
            ),
        ]
    );
    let neg = &o.record.assertions[1];
    assert_eq!(
        (
            neg.id.as_str(),
            neg.paired_positive.as_deref(),
            neg.expected_guard.as_deref(),
            neg.observed_guard.as_deref(),
            neg.passed
        ),
        (
            "b-on-a",
            Some("a-show"),
            Some("InvalidAccessKeyId"),
            Some("InvalidAccessKeyId"),
            true
        )
    );
    let (record, _) = validated(&o, "s15-allow");
    let raw = raw_steps(&o);
    assert_eq!(raw["steps"][0]["ctl"]["connection_args"], 8);
    assert_eq!(raw["steps"][1]["via"], "a");
    assert_eq!(raw["steps"][2]["saved"], serde_json::json!(["g"]));
    let text = String::from_utf8_lossy(&o.steps_raw).into_owned() + &record.to_string();
    for v in [
        S15_SUBJECT,
        S15_GRANT,
        S15_RELEASE,
        "S-1-5-32-544",
        "HTTP 403",
        NV_PROFILE,
        "--credentials",
        nv.dir.to_str().unwrap(),
    ] {
        assert!(!text.contains(v), "the evidence holds `{v}`");
    }
}

/// DENY (S2.19 slice 15 (iii)): a stdout that lacks an expected line, and a save whose stdout is not one token, are
/// ProductFailure; a negative step's forbidden command answering exit 0 is ProductFailure (observed
/// `OBSERVED_ACCEPTED`), its refusal by another code NoData (guard unproven); a bound argument naming a connection
/// flag, an actor without a credentials file and a run without a CA file run nothing (HarnessFailure, NotSent).
/// PRESERVE: `ctl_s3_commands_run_over_the_actors_connection_and_judge_guard_stdout_and_save`.
#[test]
fn ctl_s3_command_failures_map_to_outcomes() {
    let (b, actors) = bed2(Faults::default());
    let nv = FakeS3Ctl::new("s15-deny");
    let with_files = s15_actors(&actors, &nv.dir);
    let sc = Scenario::parse(S15_SCENARIO).unwrap();
    let good_show = format!("{S15_SUBJECT}\tS-1-5-32-544\t2026-11-22T00:00:00.000Z\t1\n");
    let run = |actors: &[ActorEndpoint], opts: &Options| {
        b.rt.block_on(run::run_actors(&sc, actors, opts)).unwrap()
    };
    // the expected line missing
    nv.clear();
    nv.call(1, &format!("{S15_SUBJECT}\tS-1-5-32-545\tx\t1\n"), "", 0);
    let o = run(&with_files, &s15_opts(&nv));
    assert_eq!(o.record.outcome, Outcome::ProductFailure);
    let d = o.deciding_step().unwrap();
    assert_eq!((d.step, d.result), (1, StepResult::Mismatch));
    assert!(
        d.detail
            .as_deref()
            .unwrap()
            .contains("expect.stdout entry 1"),
        "{d:?}"
    );
    assert!(!d.detail.as_deref().unwrap().contains(S15_SUBJECT));
    validated(&o, "s15-stdout");
    // the forbidden command accepted
    nv.clear();
    nv.call(1, &good_show, "", 0);
    let o = run(&with_files, &s15_opts(&nv));
    assert_eq!(o.record.outcome, Outcome::ProductFailure);
    let d = o.deciding_step().unwrap();
    assert_eq!((d.step, d.result), (2, StepResult::Mismatch));
    assert_eq!(
        o.record.assertions[1].observed_guard.as_deref(),
        Some(evidence::OBSERVED_ACCEPTED)
    );
    validated(&o, "s15-accepted");
    // refused, but by another code: the guard is unproven
    nv.clear();
    nv.call(1, &good_show, "", 0);
    nv.call(
        2,
        "",
        "nv-stxctl: identity-mappings show: HTTP 403, Code AccessDenied\n",
        4,
    );
    let o = run(&with_files, &s15_opts(&nv));
    assert_eq!(o.record.outcome, Outcome::NoData);
    assert_eq!(o.deciding_step().unwrap().result, StepResult::GuardUnproven);
    validated(&o, "s15-unproven");
    // a save whose stdout is two tokens
    nv.clear();
    nv.call(1, &good_show, "", 0);
    nv.call(
        2,
        "",
        "nv-stxctl: identity-mappings show: HTTP 403, Code InvalidAccessKeyId\n",
        4,
    );
    nv.call(3, &format!("{S15_GRANT} extra\n"), "", 0);
    let o = run(&with_files, &s15_opts(&nv));
    assert_eq!(o.record.outcome, Outcome::ProductFailure);
    let d = o.deciding_step().unwrap();
    assert_eq!((d.step, d.result), (3, StepResult::Mismatch));
    assert!(d.detail.as_deref().unwrap().contains("save g"), "{d:?}");
    assert_eq!(
        nv.log().len(),
        3,
        "the revoke never ran with no saved grant"
    );
    // nothing run: a bound connection flag, no credentials file, no CA file
    for (tag, actors, opts) in [
        (
            "bound",
            &with_files,
            Options {
                nvstxctl_args: vec!["--endpoint=127.0.0.1:1".to_owned()],
                ..s15_opts(&nv)
            },
        ),
        ("no-creds-file", &actors, s15_opts(&nv)),
        (
            "no-ca",
            &with_files,
            Options {
                ca_file: None,
                ..s15_opts(&nv)
            },
        ),
    ] {
        nv.clear();
        let o = run(actors, &opts);
        assert_eq!(o.record.outcome, Outcome::HarnessFailure, "{tag}");
        let d = o.deciding_step().unwrap();
        assert_eq!((d.step, d.result), (1, StepResult::NotSent), "{tag}");
        assert!(nv.log().is_empty(), "{tag}: nothing ran");
        validated(&o, &format!("s15-{tag}"));
    }
}

// S3.11, the agent-loop set's `missing-fixture` variant: the shipped `ext/dev2-agent-loop` on a node where CP-007's
// release is neither staged nor installed, whose bind storage refuses 503 EXT_PROVIDER_MISSING
// (services/nv-stx-storage/src/scc_metadata/plugin_binding.rs, step 2).

const AGENT_LOOP: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/ext/dev2-agent-loop/scenario.toml"
);

/// The shipped agent-loop scenario against a management stub whose bind is refused 503 `plugin_missing` with
/// `detail_code`, its actors `src` and `dst` on the two-host bed.
fn agent_loop_bind_refused(detail_code: &'static str) -> (RunOutput, usize) {
    let sc = Scenario::load(Path::new(AGENT_LOOP)).unwrap();
    let (b, actors) = bed2(Faults::default());
    let actors: Vec<ActorEndpoint> = actors
        .into_iter()
        .zip(["src", "dst"])
        .map(|(a, n)| ActorEndpoint {
            name: n.to_owned(),
            ..a
        })
        .collect();
    let (_, _, binding, _) = mgmt_stub(
        &b,
        MgmtFaults {
            bind_refused: Some(detail_code),
            ..MgmtFaults::default()
        },
    );
    let binding = run::MgmtBinding {
        actor: Some("src".to_owned()),
        ..binding
    };
    let vars = [
        ("tenant_id", "t1"),
        ("namespace_id", "ns_01h00000000000000000000035"),
        ("bucket_id", "bk_01h00000000000000000000035"),
        ("cp007_release", RELEASE),
        ("cp008_release", RELEASE),
        ("destination_grant", "00112233445566778899aabbccddeeff"),
    ];
    let o =
        b.rt.block_on(run::run_actors(&sc, &actors, &mgmt_opts(&binding, &vars)))
            .unwrap();
    let s3 = b.double.log.lock().unwrap().len();
    (o, s3)
}

/// The missing-fixture classification. DENY of a product verdict: the bind refused 503 EXT_PROVIDER_MISSING (the
/// release missing on the node) stops the run as HarnessFailure at the bind (`precondition.missing`, judged before
/// `expect`), naming the step and the reason, with no S3 request sent; a scenario whose bind only had `json` (judged
/// after a matched 201) would be ProductFailure here. ALLOW of a product verdict: the same 503 with another
/// detail_code stays ProductFailure, so `missing` hides no other refusal.
#[test]
fn a_bind_refused_provider_missing_is_a_harness_failure_never_a_product_failure() {
    let (o, s3) = agent_loop_bind_refused("EXT_PROVIDER_MISSING");
    assert_eq!(o.record.outcome, Outcome::HarnessFailure, "{:#?}", o.steps);
    let d = o.deciding_step().unwrap();
    assert_eq!(
        (d.id.as_deref(), d.result, d.observed_status),
        (
            Some("bind-cp007"),
            StepResult::PreconditionFailed,
            Some(503)
        )
    );
    assert!(results(&o)[2..].iter().all(|r| *r == StepResult::NotRun));
    assert_eq!(
        s3, 0,
        "an S3 request was sent after the precondition failed"
    );
    let why = o.record.harness_failure.clone().unwrap();
    assert!(
        why.contains("fixture missing: CP-007") && why.contains("precondition.missing"),
        "{why}"
    );
    let (o, s3) = agent_loop_bind_refused("ERR_DEPENDENCY_UNAVAILABLE");
    assert_eq!(o.record.outcome, Outcome::ProductFailure, "{:#?}", o.steps);
    let d = o.deciding_step().unwrap();
    assert_eq!(
        (d.id.as_deref(), d.observed_status),
        (Some("bind-cp007"), Some(503))
    );
    assert_eq!(s3, 0);
}

// ---- S5.11 (WP-D4-11 single-card subset): the isolation scenarios against the two-host double ---------------------

/// The shipped S5.11 isolation scenarios (code/name).
const S511: [&str; 6] = [
    "s3/two-namespace-forged-scope",
    "s3/two-namespace-presigned-replay",
    "s3/two-namespace-continuation-replay",
    "lk/two-namespace-lock-token-replay",
    "adm/two-namespace-quota",
    "tr/two-namespace-buffer-reuse",
];

fn s511(name: &str) -> Scenario {
    Scenario::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("{name}/scenario.toml")))
        .unwrap()
}

/// Runs a shipped S5.11 scenario against a two-host double with `faults`.
fn s511_run(name: &str, faults: Faults) -> RunOutput {
    let (b, actors) = bed2(faults);
    b.rt.block_on(run::run_actors(&s511(name), &actors, &opts()))
        .unwrap()
}

/// S5.11 PRESERVE: each shipped isolation scenario passes against the two-host double that models main's answers
/// (`s511_decide`, the S5.11 branch of `conn`): every assertion passes, every negative is observed refused by its
/// expected guard (and `expect.message`, checked by the driver), each has a positive pair, the record validates and
/// pins `steps.json.raw`, which carries the scenario's `not_available` entries as written. This proves the files and
/// the driver's new steps agree with the double, not with main: the product's answers are the card run's.
#[test]
fn s511_each_isolation_scenario_passes_against_the_modelled_double() {
    for name in S511 {
        let o = s511_run(name, Faults::default());
        assert_eq!(o.record.outcome, Outcome::Pass, "{name}: {:#?}", o.steps);
        assert!(o.record.assertions.iter().all(|a| a.passed), "{name}");
        let negatives: Vec<_> = o
            .record
            .assertions
            .iter()
            .filter(|a| a.polarity == evidence::Polarity::Negative)
            .collect();
        assert!(negatives.len() >= 2, "{name}: deny cases");
        for a in &negatives {
            assert_eq!(a.observed_guard, a.expected_guard, "{name}: {}", a.id);
            let pair = a.paired_positive.as_deref().unwrap();
            assert!(
                o.record.assertions.iter().any(|p| p.id == pair
                    && p.polarity == evidence::Polarity::Positive
                    && p.passed),
                "{name}: {} pairs with a passing positive",
                a.id
            );
        }
        let (_, verdict) = validated(&o, &format!("s511-{}", name.replace('/', "-")));
        assert!(verdict.no_data_reasons.is_empty(), "{name}: {verdict:?}");
        let raw: serde_json::Value = serde_json::from_slice(&o.steps_raw).unwrap();
        let sc = s511(name);
        assert_eq!(
            raw["not_available"].as_array().map_or(0, Vec::len),
            sc.not_available.len(),
            "{name}"
        );
        for (k, na) in sc.not_available.iter().enumerate() {
            assert_eq!(raw["not_available"][k]["missing"], na.missing.as_str());
            assert_eq!(raw["not_available"][k]["deny"], na.deny.as_str());
        }
        no_tenant_secret(&o);
    }
}

/// The negative assertion `id` of a run: (passed, observed guard).
fn s511_negative(o: &RunOutput, id: &str) -> (bool, Option<String>) {
    let a = o
        .record
        .assertions
        .iter()
        .find(|a| a.id == id)
        .unwrap_or_else(|| panic!("no assertion {id}: {:#?}", o.steps));
    (a.passed, a.observed_guard.clone())
}

/// S5.11 DENY, one leaking double per scenario: each new step fails on the leak it exists to catch.
/// - `host_of`: a double serving a Host other than the SNI answers 200, the forbidden request accepted;
/// - continuation tokens: a double opening another namespace's token answers 200;
/// - `concurrent`: a double admitting 128 KiB over the ceiling admits two of the four racing PUTs (a single over-limit
///   PUT is still refused), so the race alone fails, observed accepted;
/// - `expect.message`: a double refusing presigned requests with another `<Message>` (the same status and `<Code>`)
///   leaves the guard unproven, NoData: the message pins the exact registered refusal.
#[test]
fn s511_a_leaking_double_fails_the_step_built_to_catch_it() {
    let host = s511_run(
        "s3/two-namespace-forged-scope",
        Faults {
            host_unchecked: true,
            ..Faults::default()
        },
    );
    assert_eq!(host.record.outcome, Outcome::ProductFailure);
    assert_eq!(
        s511_negative(&host, "b-host-of-a"),
        (false, Some(evidence::OBSERVED_ACCEPTED.to_owned()))
    );
    let token = s511_run(
        "s3/two-namespace-continuation-replay",
        Faults {
            token_any_namespace: true,
            ..Faults::default()
        },
    );
    assert_eq!(token.record.outcome, Outcome::ProductFailure);
    assert_eq!(
        s511_negative(&token, "b-replays-a-token"),
        (false, Some(evidence::OBSERVED_ACCEPTED.to_owned()))
    );
    let race = s511_run(
        "adm/two-namespace-quota",
        Faults {
            quota_slack: 128 << 10,
            ..Faults::default()
        },
    );
    assert_eq!(race.record.outcome, Outcome::ProductFailure);
    assert!(s511_negative(&race, "a-over").0, "{:#?}", race.steps);
    assert_eq!(
        s511_negative(&race, "a-race"),
        (false, Some(evidence::OBSERVED_ACCEPTED.to_owned()))
    );
    let a_race = race
        .steps
        .iter()
        .find(|s| s.id.as_deref() == Some("a-race"))
        .unwrap();
    assert!(
        a_race
            .detail
            .as_deref()
            .unwrap_or("")
            .starts_with("2 of 4 admitted, 1 expected"),
        "{a_race:?}"
    );
    // the run owns both admitted objects: cleanup deletes them (and the earlier ones) after the failure
    assert_eq!(
        race.cleanup
            .iter()
            .filter(|c| c.key.contains("/race-"))
            .count(),
        2,
        "{:?}",
        race.cleanup
    );
    let message = s511_run(
        "s3/two-namespace-presigned-replay",
        Faults {
            presigned_message: Some("Not implemented."),
            ..Faults::default()
        },
    );
    assert_eq!(message.record.outcome, Outcome::NoData);
    assert_eq!(
        s511_negative(&message, "a-presigned-own"),
        (false, Some("NotImplemented".to_owned()))
    );
}

/// S5.11: a presigned step sends query authentication only (no Authorization, no x-amz-* header, host the only signed
/// header), and a `host_of` step's Host is the named actor's while its TLS SNI stays its own endpoint's (the double
/// records both: the request is answered 421 because they differ).
#[test]
fn s511_presigned_and_host_of_requests_are_what_the_steps_say() {
    let (b, actors) = bed2(Faults::default());
    let o =
        b.rt.block_on(run::run_actors(
            &s511("s3/two-namespace-presigned-replay"),
            &actors,
            &opts(),
        ))
        .unwrap();
    assert_eq!(o.record.outcome, Outcome::Pass);
    let heads = b.double.heads.lock().unwrap().clone();
    let pre: Vec<_> = heads
        .iter()
        .filter(|h| h.target.contains("X-Amz-Signature="))
        .collect();
    assert_eq!(pre.len(), 2);
    for h in pre {
        assert_eq!(h.method, "GET");
        assert!(
            h.target.contains("X-Amz-SignedHeaders=host&"),
            "{}",
            h.target
        );
        assert!(
            h.target.contains(&format!("X-Amz-Credential={KEY_A}%2F")),
            "{}",
            h.target
        );
        let names: Vec<&str> = h.headers.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, ["host"], "{names:?}");
    }
    let (b, actors) = bed2(Faults::default());
    let o =
        b.rt.block_on(run::run_actors(
            &s511("s3/two-namespace-forged-scope"),
            &actors,
            &opts(),
        ))
        .unwrap();
    assert_eq!(o.record.outcome, Outcome::Pass);
    let s = o
        .steps
        .iter()
        .find(|s| s.id.as_deref() == Some("b-host-of-a"))
        .unwrap();
    assert_eq!(s.observed_status, Some(421));
    let heads = b.double.heads.lock().unwrap().clone();
    let auth_of = |h: &http1::RequestHead| {
        http1::header(&h.headers, "authorization")
            .unwrap_or("")
            .to_owned()
    };
    // b's request (b's credential) named a's host, and signed it
    assert!(
        heads
            .iter()
            .any(|h| http1::header(&h.headers, "host") == Some(HOST_A)
                && auth_of(h).contains(&format!("Credential={KEY_B}/"))
                && auth_of(h).contains("SignedHeaders=host;"))
    );
}

/// S5.11 (XO MAJOR, 24 Nov): a deny a `[[not_available]]` entry names is no isolation proof. ALLOW: against the
/// double, the presigned replay deny `a-presigned-on-b` answered its expected 501 reads `not-available`, never `pass`,
/// keeps the run's Pass, and `cell_counts` and the summary count it apart from the passes. DENY: a refusal that is
/// not the expected one (another `<Message>`) is never `not-available`: the run is NoData, no cell passes.
#[test]
fn s511_not_available_cell_is_counted_apart_never_a_pass() {
    let name = "s3/two-namespace-presigned-replay";
    let o = s511_run(name, Faults::default());
    assert_eq!(o.record.outcome, Outcome::Pass);
    let raw: serde_json::Value = serde_json::from_slice(&o.steps_raw).unwrap();
    let cells = raw["cells"].as_array().unwrap();
    let replay = cells
        .iter()
        .find(|c| c["deny"] == "a-presigned-on-b")
        .unwrap();
    assert_eq!(replay["cell"], run::CELL_NOT_AVAILABLE, "{replay}");
    assert!(
        replay["why"]
            .as_str()
            .unwrap()
            .contains("presigned-url-replay"),
        "{replay}"
    );
    let step = o
        .steps
        .iter()
        .find(|s| s.id.as_deref() == Some("a-presigned-on-b"))
        .unwrap();
    assert_eq!(step.observed_status, Some(501));
    // the scenario's other presigned deny (on the signer's own endpoint) is named by its own entry: also no isolation
    // proof, so neither presigned refusal counts as a pass
    let own = cells
        .iter()
        .find(|c| c["deny"] == "a-presigned-own")
        .unwrap();
    assert_eq!(own["cell"], run::CELL_NOT_AVAILABLE, "{own}");
    assert!(
        own["why"]
            .as_str()
            .unwrap()
            .contains("presigned-url-own-endpoint"),
        "{own}"
    );
    assert_eq!(
        raw["cell_counts"],
        serde_json::json!({ "pass": 0, "not_available": 2, "fail": 0, "no_data": 0 })
    );
    let counts = run::CellCounts::of(&o.cells);
    assert_eq!(
        counts.to_string(),
        "cells: pass 0, not-available 2, fail 0, no-data 0"
    );
    let o = s511_run(
        name,
        Faults {
            presigned_message: Some("Some other refusal."),
            ..Faults::default()
        },
    );
    assert_eq!(o.record.outcome, Outcome::NoData);
    assert!(
        o.cells
            .iter()
            .all(|c| c.cell != run::CELL_NOT_AVAILABLE && c.cell != run::CELL_PASS),
        "{:?}",
        o.cells
    );
}

/// S5.11 (XO condition of row s511b): a deny is graded only with its paired allow in the same run. DENY: a double
/// that refuses tenant B's OWN lock acquire (the allow of every B-side lock-token deny) never gives a Pass: the run
/// stops at the failed allow (a product failure of that positive, never relabelled: SEAM-01 INV-WS-26), no negative
/// assertion is recorded passed, and every deny cell in `steps.json.raw` `cells` is `no-data`, naming its allow and
/// why. PRESERVE: the same scenario against the intact double has every cell `pass`, each naming its allow.
#[test]
fn s511_a_failed_allow_leaves_its_deny_cells_no_data_never_pass() {
    let cells = |o: &RunOutput| -> Vec<serde_json::Value> {
        let raw: serde_json::Value = serde_json::from_slice(&o.steps_raw).unwrap();
        raw["cells"].as_array().cloned().unwrap_or_default()
    };
    let name = "lk/two-namespace-lock-token-replay";
    let ok = s511_run(name, Faults::default());
    assert_eq!(ok.record.outcome, Outcome::Pass);
    let ok_cells = cells(&ok);
    assert_eq!(ok_cells.len(), 5, "{ok_cells:?}");
    for c in &ok_cells {
        assert_eq!(c["cell"], run::CELL_PASS, "{c}");
        let allow = c["allow"].as_str().unwrap();
        let a = ok.record.assertions.iter().find(|a| a.id == allow).unwrap();
        assert!(
            a.passed && a.polarity == evidence::Polarity::Positive,
            "{c}"
        );
    }
    let o = s511_run(
        name,
        Faults {
            refuse_acquire_on: Some(HOST_B),
            ..Faults::default()
        },
    );
    assert_ne!(o.record.outcome, Outcome::Pass);
    assert_eq!(o.record.outcome, Outcome::ProductFailure);
    assert!(
        !o.record
            .assertions
            .iter()
            .any(|a| a.polarity == evidence::Polarity::Negative && a.passed),
        "{:#?}",
        o.record.assertions
    );
    let got = cells(&o);
    assert_eq!(got.len(), 5);
    for c in &got {
        assert_eq!(c["cell"], run::CELL_NO_DATA, "{c}");
        assert!(c["why"].as_str().is_some_and(|w| !w.is_empty()), "{c}");
    }
    let b_put = got.iter().find(|c| c["deny"] == "b-put-a-token").unwrap();
    assert_eq!(b_put["allow"], "b-put-own-token");
    assert!(
        b_put["why"]
            .as_str()
            .unwrap()
            .starts_with("its allow b-put-own-token ended"),
        "{b_put}"
    );
    let (_, verdict) = validated(&o, "s511-unpaired");
    assert!(verdict.is_valid());
}
