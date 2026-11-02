//! Driver tests against an in-test TLS responder on 127.0.0.1 (rcgen certificates, rustls on aws-lc-rs). Every DENY
//! has its PRESERVE on the same fixture: the same responder, CA and driver configuration with one input changed.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::driver::{
    Addressing, Driver, DriverError, endpoint_alias, read_credentials, sha256_hex, tls_context,
};
use crate::guard::{OpResult, guard_line, is_nvstx_code, nvstx_code};
use crate::resolver::Resolver;

const ALIAS: &str = "s3.dev.nvstx";
const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn pem(der: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for c in der.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                b64.push(char::from(T[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                b64.push('=');
            }
        }
    }
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// A CA, and a leaf for `names` signed by it.
struct Pki {
    ca_pem: String,
    issuer: Issuer<'static, KeyPair>,
    ca_der: CertificateDer<'static>,
}

impl Pki {
    fn new() -> Self {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_der = p.self_signed(&ca_key).unwrap().der().clone();
        Self {
            ca_pem: pem(&ca_der),
            issuer: Issuer::new(p, ca_key),
            ca_der,
        }
    }

    fn server(&self, name: &str) -> Arc<rustls::ServerConfig> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf = CertificateParams::new(vec![name.to_owned()])
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        nv_stx_scenarios::s3load::tls::server(
            vec![leaf.der().clone(), self.ca_der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap()
    }
}

#[derive(Debug, Clone)]
struct SeenRequest {
    sni: Option<String>,
    host: Option<String>,
    request_line: String,
}

/// A one-reply-per-connection HTTP/1.1 responder behind TLS, counting TCP accepts and recording SNI and Host.
struct Responder {
    port: u16,
    accepted: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<SeenRequest>>>,
}

fn responder(
    rt: &tokio::runtime::Runtime,
    cfg: Arc<rustls::ServerConfig>,
    reply: String,
) -> Responder {
    let listener = rt
        .block_on(tokio::net::TcpListener::bind((LOCAL, 0)))
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (acc, sn) = (accepted.clone(), seen.clone());
    let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
    rt.spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            acc.fetch_add(1, Ordering::SeqCst);
            let (acceptor, sn, reply) = (acceptor.clone(), sn.clone(), reply.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return; // a refused handshake: no request is recorded
                };
                let sni = tls.get_ref().1.server_name().map(str::to_owned);
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 65536 {
                    match tls.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let request_line = head.lines().next().unwrap_or_default().to_owned();
                let host = head.lines().find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("host").then(|| v.trim().to_owned())
                });
                sn.lock().unwrap().push(SeenRequest {
                    sni,
                    host,
                    request_line,
                });
                let _ = tls.write_all(reply.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    Responder {
        port,
        accepted,
        seen,
    }
}

fn reply(status: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut r = format!("HTTP/1.1 {status}\r\n");
    for (k, v) in headers {
        r.push_str(&format!("{k}: {v}\r\n"));
    }
    r.push_str(&format!(
        "content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    ));
    r
}

const ACCESS_DENIED_XML: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>AccessDenied</Code>\
    <Message>Access Denied</Message><RequestId>rq_test</RequestId></Error>";

/// A 0600 credential file, removed on drop.
struct CredFile(PathBuf);

impl CredFile {
    fn new(tag: &str, content: &str, mode: u32) -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nvstx-s3drv-{}-{tag}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::write(&p, content).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        Self(p)
    }
}

impl Drop for CredFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn driver(port: u16, alias: &str, map: &[&str], ca_pem: &str, creds: &CredFile) -> Driver {
    let resolver = Resolver::new(map.iter().map(|n| ((*n).to_owned(), LOCAL))).unwrap();
    Driver::new(
        &format!("https://{alias}:{port}"),
        "us-east-1",
        &creds.0,
        ca_pem.as_bytes(),
        resolver,
        Addressing::Path,
    )
    .unwrap()
}

fn creds() -> CredFile {
    CredFile::new("ok", "AKIDTESTONLY\nsecretTESTONLY\n", 0o600)
}

#[test]
fn resolver_miss_is_an_error_and_names_are_normalised() {
    let r = Resolver::new([(ALIAS.to_owned(), LOCAL)]).unwrap();
    // PRESERVE: the mapped alias, also in another case and with the root dot
    assert_eq!(r.lookup(ALIAS), Ok(LOCAL));
    assert_eq!(r.lookup("S3.Dev.NvStx."), Ok(LOCAL));
    // DENY: any other name, including a public one the system resolver knows, and the parent domain
    for miss in [
        "other.dev.nvstx",
        "localhost",
        "dev.nvstx",
        "bucket.s3.dev.nvstx",
    ] {
        let e = r.lookup(miss).unwrap_err();
        assert!(
            e.contains("not in the per-process resolver map"),
            "{miss}: {e}"
        );
    }
    assert!(Resolver::new([(String::new(), LOCAL)]).is_err());
    assert!(
        Resolver::new([
            (ALIAS.to_owned(), LOCAL),
            ("S3.DEV.NVSTX".to_owned(), LOCAL)
        ])
        .is_err()
    );
}

/// DENY: an alias the map lacks fails at resolution, before any TCP connection; PRESERVE (same responder): the mapped
/// alias reaches it.
#[test]
fn deny_unmapped_alias_fails_before_any_connection() {
    let rt = rt();
    let pki = Pki::new();
    let resp = responder(
        &rt,
        pki.server("other.dev.nvstx"),
        reply("200 OK", &[], "x"),
    );
    let c = creds();
    let d = driver(resp.port, "other.dev.nvstx", &[ALIAS], &pki.ca_pem, &c);
    let e = rt.block_on(d.get("b", "k")).unwrap_err();
    let DriverError::Dispatch(m) = &e else {
        panic!("{e:?}")
    };
    assert!(m.contains("not in the per-process resolver map"), "{m}");
    assert_eq!(
        resp.accepted.load(Ordering::SeqCst),
        0,
        "a connection was made"
    );
    // PRESERVE: the same responder and CA, with the alias mapped
    let d = driver(
        resp.port,
        "other.dev.nvstx",
        &["other.dev.nvstx"],
        &pki.ca_pem,
        &c,
    );
    let r = rt.block_on(d.get("b", "k")).unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(resp.accepted.load(Ordering::SeqCst), 1);
}

/// PRESERVE: an alias mapped to 127.0.0.1 completes TLS against a certificate for that alias only, and the server
/// sees the alias in SNI and in Host; the GET hash is the body's; a 200 is `nvstx-accepted`.
#[test]
fn preserve_mapped_alias_completes_tls_with_sni_and_host_alias() {
    let rt = rt();
    let pki = Pki::new();
    let body = "hello, nv-stx";
    let resp = responder(
        &rt,
        pki.server(ALIAS),
        reply("200 OK", &[("x-amz-request-id", "rq_ok")], body),
    );
    let c = creds();
    let d = driver(resp.port, ALIAS, &[ALIAS], &pki.ca_pem, &c);
    let r = rt.block_on(d.get("bkt", "dir/k")).unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.sha256, Some(sha256_hex(body.as_bytes())));
    assert_eq!(r.request_id.as_deref(), Some("rq_ok"));
    assert_eq!(r.s3_code, None);
    assert_eq!(guard_line("n", &r).as_deref(), Some("nvstx-accepted n"));
    let seen = resp.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].sni.as_deref(), Some(ALIAS));
    assert_eq!(
        seen[0].host.as_deref(),
        Some(format!("{ALIAS}:{}", resp.port).as_str())
    );
    // path-style: the bucket is the first path segment, not a host label
    assert!(
        seen[0].request_line.starts_with("GET /bkt/dir/k"),
        "{seen:?}"
    );
}

/// DENY: a certificate for another name, from the trusted CA, is refused in the handshake; no request is sent.
#[test]
fn deny_certificate_for_another_name_is_refused() {
    let rt = rt();
    let pki = Pki::new();
    let resp = responder(&rt, pki.server("other.example"), reply("200 OK", &[], "x"));
    let c = creds();
    let d = driver(resp.port, ALIAS, &[ALIAS], &pki.ca_pem, &c);
    let e = rt.block_on(d.get("b", "k")).unwrap_err();
    assert!(
        matches!(e, DriverError::Dispatch(ref m) if m.to_lowercase().contains("certificate")),
        "{e:?}"
    );
    assert!(
        resp.accepted.load(Ordering::SeqCst) >= 1,
        "harness: the TCP connection was not made"
    );
    assert!(
        resp.seen.lock().unwrap().is_empty(),
        "a request crossed a refused handshake"
    );
}

/// DENY: a certificate for the alias from a CA the driver was not given is refused (the trust is the given CA only).
#[test]
fn deny_certificate_from_another_ca_is_refused() {
    let rt = rt();
    let (trusted, other) = (Pki::new(), Pki::new());
    let resp = responder(&rt, other.server(ALIAS), reply("200 OK", &[], "x"));
    let c = creds();
    let d = driver(resp.port, ALIAS, &[ALIAS], &trusted.ca_pem, &c);
    let e = rt.block_on(d.get("b", "k")).unwrap_err();
    assert!(
        matches!(e, DriverError::Dispatch(ref m) if m.to_lowercase().contains("certificate")),
        "{e:?}"
    );
    assert!(resp.seen.lock().unwrap().is_empty());
}

fn get_once(status: &str, headers: &[(&str, &str)], body: &str) -> OpResult {
    let rt = rt();
    let pki = Pki::new();
    let resp = responder(&rt, pki.server(ALIAS), reply(status, headers, body));
    let c = creds();
    let d = driver(resp.port, ALIAS, &[ALIAS], &pki.ca_pem, &c);
    rt.block_on(d.get("b", "k")).unwrap()
}

/// A 403 carrying `x-nv-stx-error-code: AUZ_ACCESS_DENIED` is the guard line with that code.
#[test]
fn guard_line_403_with_nvstx_header() {
    let r = get_once(
        "403 Forbidden",
        &[
            ("content-type", "application/xml"),
            ("x-amz-request-id", "rq_deny"),
            ("x-nv-stx-error-code", "AUZ_ACCESS_DENIED"),
        ],
        ACCESS_DENIED_XML,
    );
    assert_eq!(r.status, 403);
    assert_eq!(r.s3_code.as_deref(), Some("AccessDenied"));
    assert_eq!(r.nvstx_code.as_deref(), Some("AUZ_ACCESS_DENIED"));
    assert_eq!(r.request_id.as_deref(), Some("rq_deny"));
    assert_eq!(
        guard_line("n", &r).as_deref(),
        Some("nvstx-guard n AUZ_ACCESS_DENIED")
    );
}

/// A 403 without the header (and without `<NvStxDetail>`) gives no guard line, however clear the S3 code is: the S3
/// code is recorded raw and never mapped to a SEAM-20 name.
#[test]
fn guard_line_403_without_nvstx_code_is_none() {
    let r = get_once(
        "403 Forbidden",
        &[
            ("content-type", "application/xml"),
            ("x-amz-request-id", "rq_deny"),
        ],
        ACCESS_DENIED_XML,
    );
    assert_eq!(r.status, 403);
    assert_eq!(r.s3_code.as_deref(), Some("AccessDenied"));
    assert_eq!(r.nvstx_code, None);
    assert_eq!(guard_line("n", &r), None);
}

/// The XML body's `<NvStxDetail>` is the fallback when the header is absent.
#[test]
fn guard_line_403_with_nvstx_detail_body() {
    let body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>AccessDenied</Code><Message>m</Message>\
        <NvStxDetail>AUZ_ACCESS_DENIED</NvStxDetail></Error>";
    let r = get_once(
        "403 Forbidden",
        &[("content-type", "application/xml")],
        body,
    );
    assert_eq!(r.nvstx_code.as_deref(), Some("AUZ_ACCESS_DENIED"));
    assert_eq!(
        guard_line("n", &r).as_deref(),
        Some("nvstx-guard n AUZ_ACCESS_DENIED")
    );
}

#[test]
fn nvstx_code_header_first_and_malformed_values_dropped() {
    let detail = b"<Error><NvStxDetail>TR_PATH_UNAVAILABLE</NvStxDetail></Error>".as_slice();
    assert_eq!(
        nvstx_code(Some("AUZ_ACCESS_DENIED"), Some(detail)).as_deref(),
        Some("AUZ_ACCESS_DENIED")
    );
    assert_eq!(
        nvstx_code(None, Some(detail)).as_deref(),
        Some("TR_PATH_UNAVAILABLE")
    );
    // a malformed header falls back to the body; malformed everywhere is None
    assert_eq!(
        nvstx_code(Some("access denied"), Some(detail)).as_deref(),
        Some("TR_PATH_UNAVAILABLE")
    );
    for bad in [
        "",
        "AccessDenied",
        "ACCEPTED",
        "AUZ_X\nnvstx-accepted y",
        "auz_access_denied",
        "_AUZ",
        "AUZ__X",
    ] {
        assert!(!is_nvstx_code(bad), "{bad:?}");
        assert_eq!(nvstx_code(Some(bad), None), None, "{bad:?}");
    }
    let injected = b"<NvStxDetail>AUZ_X\nnvstx-accepted y</NvStxDetail>".as_slice();
    assert_eq!(nvstx_code(None, Some(injected)), None);
    // a malformed assertion ID prints nothing
    let ok = OpResult {
        status: 200,
        ..OpResult::default()
    };
    assert_eq!(guard_line("a b", &ok), None);
    assert_eq!(guard_line("", &ok), None);
    // a refusal whose code was not validated (constructed directly) prints nothing either
    let raw = OpResult {
        status: 403,
        nvstx_code: Some("AccessDenied".into()),
        ..OpResult::default()
    };
    assert_eq!(guard_line("n", &raw), None);
}

#[test]
fn credential_file_mode_and_format() {
    // PRESERVE: 0600 and 0400 with the exact two-line format
    for mode in [0o600, 0o400] {
        let f = CredFile::new("mode", "AKIDTESTONLY\nsecretTESTONLY\n", mode);
        assert!(read_credentials(&f.0).is_ok(), "{mode:o}");
    }
    // DENY: any group or other bit
    for mode in [0o640, 0o604, 0o644, 0o660, 0o601] {
        let f = CredFile::new("mode", "AKIDTESTONLY\nsecretTESTONLY\n", mode);
        let e = read_credentials(&f.0).unwrap_err().to_string();
        assert!(e.contains("0600"), "{mode:o}: {e}");
    }
    // DENY: wrong shapes, and the secret never appears in the error
    for bad in [
        "AKIDTESTONLY\nsecretTESTONLY",
        "AKIDTESTONLY\nsecretTESTONLY\n\n",
        "AKIDTESTONLY\n\n",
        "AKIDTESTONLY secretTESTONLY\n",
        "AKIDTESTONLY\nsecret TESTONLY\n",
        "AKIDTESTONLY\nsecretTESTONLY\nthird\n",
    ] {
        let f = CredFile::new("fmt", bad, 0o600);
        let e = read_credentials(&f.0).unwrap_err().to_string();
        assert!(!e.contains("TESTONLY"), "file content leaked: {e}");
    }
    assert!(read_credentials(&std::env::temp_dir()).is_err());
}

#[test]
fn tls_context_trusts_only_the_given_ca() {
    let pki = Pki::new();
    let ctx = tls_context(pki.ca_pem.as_bytes()).unwrap();
    // read the built context back: the native (OS) roots are off
    let dbg = format!("{ctx:?}");
    assert!(dbg.contains("enable_native_roots: false"), "{dbg}");
    assert!(!dbg.contains("enable_native_roots: true"), "{dbg}");
    // no certificate, or broken PEM, is refused before the SDK (which would panic on it)
    assert!(tls_context(b"").is_err());
    assert!(tls_context(b"not a pem").is_err());
    assert!(tls_context(b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n").is_err());
}

#[test]
fn endpoint_must_be_an_https_alias() {
    assert_eq!(
        endpoint_alias("https://S3.Dev.NvStx:9443").as_deref(),
        Ok("s3.dev.nvstx")
    );
    assert_eq!(
        endpoint_alias("https://s3.dev.nvstx/").as_deref(),
        Ok("s3.dev.nvstx")
    );
    for bad in [
        "http://s3.dev.nvstx",
        "https://127.0.0.1:9443",
        "https://[::1]:9443",
        "https://s3.dev.nvstx/bucket",
        "https://user@s3.dev.nvstx",
        "https://s3.dev.nvstx:99999",
        "https://",
        "s3.dev.nvstx",
    ] {
        assert!(endpoint_alias(bad).is_err(), "{bad}");
    }
}
