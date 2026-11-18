//! WP-D1-09 task 3 over real HTTPS: the probes' management client (`nv_stx_scenarios::mgmt::HttpsClient`) against a
//! loopback TLS server, so the real adapter is exercised, not only the probes' doubles.
//!
//! - the readiness probe sends the session token as a bearer and reads `/v1/readiness`;
//! - a server whose certificate the given CA did not sign is unreachable (per SEAM-01 §3.20, `NoData`), never healthy;
//! - `probes run` refuses a 0644 token file before it connects (deny), and with the same token at 0600 it reads the
//!   readiness route with the bearer and shows the token in neither stdout nor stderr (allow).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code; SEAM-01 §3.11

use nv_stx_net::tls::{NodeCertSource, ServerIdentity, TlsPolicyId, server_config};
use nv_stx_scenarios::mgmt::{Endpoint, HttpsClient, Secret};
use nv_stx_scenarios::probes::{AgentReadiness, cli, gate};
use nv_stx_scenarios::s3load::{http1, tls};
use nv_stx_testkit::evidence::{HealthProbe, Outcome, ProbeRecord, ProbeResult};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{AlertDescription, ServerConfig};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const TOKEN: &str = "nvx1a_LOOPBACKSESSIONTOKEN0123456789";

/// A CA and a leaf for 127.0.0.1 it signed.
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
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    (
        ca_der.clone(),
        vec![leaf.der().clone(), ca_der],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

/// RFC 7468 PEM text of `der` under `label` (rcgen's `pem` feature is not enabled in the workspace).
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
            if i <= chunk.len() {
                text.push(char::from(B64[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                text.push('=');
            }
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

/// What the server saw of one request.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    target: String,
    authorization: Option<String>,
}

/// What a server recorded: every TCP connection it accepted, and every request it read.
#[derive(Clone, Default)]
struct Log {
    accepted: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<Seen>>>,
}

/// The one node identity of the stand-in agent.
#[derive(Debug)]
struct Node(Arc<CertifiedKey>);

impl NodeCertSource for Node {
    fn current(&self) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// The agent's own `agent.mgmt` server config (`nv_stx_net::tls::server_config(tls.mgmt)`, node identity), so the
/// loopback server applies the agent's rules: TLS 1.3, and no certificate for a ClientHello without a management ALPN
/// token (SEAM-12 INV-NET-38; alert `access_denied`).
fn agent_mgmt_tls(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Arc<ServerConfig> {
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
    let node = Node(Arc::new(CertifiedKey::new(chain, signer)));
    Arc::new(server_config(TlsPolicyId::Mgmt, ServerIdentity::Node(Arc::new(node))).unwrap())
}

/// A one-request-per-connection HTTPS server answering `answer(method, target)`, under the agent's `tls.mgmt` rules.
async fn serve(answer: fn(&str, &str) -> (u16, String)) -> (u16, CertificateDer<'static>, Log) {
    let (ca, chain, key) = pki();
    let acceptor = TlsAcceptor::from(agent_mgmt_tls(chain, key));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let log = Log::default();
    let srv = log.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = l.accept().await else {
                return;
            };
            srv.accepted.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let seen = srv.seen.clone();
            tokio::spawn(async move {
                let Ok(s) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut r = BufReader::new(s);
                let Ok(Some(raw)) = http1::read_head(&mut r).await else {
                    return;
                };
                let h = http1::parse_request(&raw).unwrap();
                seen.lock().unwrap().push(Seen {
                    method: h.method.clone(),
                    target: h.target.clone(),
                    authorization: http1::header(&h.headers, "authorization").map(str::to_owned),
                });
                let (status, b) = answer(&h.method, &h.target);
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                    b.len()
                );
                let mut s = r.into_inner();
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (port, ca, log)
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// A runtime whose worker thread keeps serving while the test thread runs the CLI (which builds its own runtime, so
/// it must not run inside one).
fn server_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap()
}

fn client(port: u16, ca: CertificateDer<'static>) -> HttpsClient {
    HttpsClient::new(
        Endpoint::parse(&format!("https://127.0.0.1:{port}")).unwrap(),
        tls::client(vec![ca]).unwrap(),
        Secret::new(TOKEN.into()).unwrap(),
    )
}

fn agent(method: &str, target: &str) -> (u16, String) {
    match (method, target) {
        ("GET", "/v1/readiness") => (
            200,
            r#"{"management":{"ready":true,"listeners":["agent.mgmt"]},"data":{"ready":false,"state":"unconfigured","reasons":[]}}"#
                .into(),
        ),
        // the agent's answer to a verified caller on a path with no registry row (SEAM-17 INV-MGT-05)
        _ => (
            404,
            r#"{"type":"about:blank","title":"Not Found","status":404,"code":"not_found"}"#.into(),
        ),
    }
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nvstx-scn-probes-https-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
    // the umask may have narrowed the create mode; set it exactly
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A `probes run` config naming the loopback agent, its CA (written beside it) and a token file at `mode`.
fn cli_config(dir: &Path, port: u16, ca: &CertificateDer<'static>, mode: u32) -> PathBuf {
    let ca_path = dir.join("ca.pem");
    std::fs::write(&ca_path, pem("CERTIFICATE", ca.as_ref())).unwrap();
    let tok = dir.join("token");
    write_mode(&tok, format!("{TOKEN}\n").as_bytes(), mode);
    let cfg = dir.join("probes.toml");
    std::fs::write(
        &cfg,
        format!(
            "[mgmt]\nurl = \"https://127.0.0.1:{port}\"\nca = {:?}\ntoken_file = {:?}\n[agent_readiness]\ntimeout_ms = 10000\n",
            ca_path.to_str().unwrap(),
            tok.to_str().unwrap()
        ),
    )
    .unwrap();
    cfg
}

/// A multi-node `probes run` config (WP-D4-02 task 2) whose one `[[member]]` names the loopback agent through its own
/// `[member.mgmt]`, with the token file at `mode`. Nothing else is configured.
fn member_cli_config(dir: &Path, port: u16, ca: &CertificateDer<'static>, mode: u32) -> PathBuf {
    let ca_path = dir.join("ca.pem");
    std::fs::write(&ca_path, pem("CERTIFICATE", ca.as_ref())).unwrap();
    let tok = dir.join("member-token");
    write_mode(&tok, format!("{TOKEN}\n").as_bytes(), mode);
    let cfg = dir.join("probes.toml");
    std::fs::write(
        &cfg,
        format!(
            "[[member]]\nname = \"card-a\"\ntimeout_ms = 10000\n[member.mgmt]\nurl = \"https://127.0.0.1:{port}\"\n\
             ca = {:?}\ntoken_file = {:?}\n",
            ca_path.to_str().unwrap(),
            tok.to_str().unwrap()
        ),
    )
    .unwrap();
    cfg
}

fn run_cli(cfg: &Path) -> (u8, String, String) {
    let args: Vec<String> = ["run", "--config", cfg.to_str().unwrap()]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let (mut o, mut e) = (Vec::new(), Vec::new());
    let code = cli(&args, &mut o, &mut e);
    (
        code,
        String::from_utf8(o).unwrap(),
        String::from_utf8(e).unwrap(),
    )
}

#[test]
fn the_readiness_probe_sends_the_bearer_and_is_healthy() {
    rt().block_on(async {
        let (port, ca, log) = serve(agent).await;
        let p = AgentReadiness {
            client: client(port, ca),
            require_data: false,
            timeout: Duration::from_secs(10),
        };
        let r = p.probe().await;
        assert_eq!(r, ProbeResult::Healthy {});
        let seen = log.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            (seen[0].method.as_str(), seen[0].target.as_str()),
            ("GET", "/v1/readiness")
        );
        assert_eq!(
            seen[0].authorization.as_deref(),
            Some(format!("Bearer {TOKEN}").as_str())
        );
        // data readiness required: the same agent is unhealthy
        let p = AgentReadiness {
            require_data: true,
            ..p
        };
        assert!(matches!(p.probe().await, ProbeResult::Unhealthy { .. }));
    });
}

#[test]
fn a_server_the_ca_did_not_sign_is_unreachable() {
    rt().block_on(async {
        let (port, _ca, log) = serve(agent).await;
        let (other_ca, _, _) = pki();
        let p = AgentReadiness {
            client: client(port, other_ca),
            require_data: false,
            timeout: Duration::from_secs(10),
        };
        let r = p.probe().await;
        assert!(
            matches!(&r, ProbeResult::Unreachable { transport } if transport.contains("TLS")),
            "{r:?}"
        );
        assert!(log.seen.lock().unwrap().is_empty());
        let rec = ProbeRecord {
            name: p.name().to_owned(),
            result: r,
        };
        assert_eq!(gate(&[rec]), Some(Outcome::NoData));
    });
}

/// The alert a client received when its handshake failed.
fn received_alert(e: &std::io::Error) -> Option<AlertDescription> {
    match e.get_ref()?.downcast_ref::<rustls::Error>()? {
        rustls::Error::AlertReceived(a) => Some(*a),
        _ => None,
    }
}

// ALLOW (17 Nov row 39): the management client, built from the S3 driver's no-ALPN config exactly as `scenario run
// --mgmt` builds it, offers `http/1.1`, gets the agent's certificate under the agent's own tls.mgmt rules and an
// answer. DENY: that same config used as is (the client before the fix) is refused with alert `access_denied` before
// any request reaches the server. PRESERVE: the S3 config itself still offers no ALPN.
#[test]
fn the_mgmt_client_offers_http11_and_a_no_alpn_hello_is_refused() {
    rt().block_on(async {
        let (port, ca, log) = serve(agent).await;
        let s3 = tls::client(vec![ca.clone()]).unwrap();

        let r = client(port, ca.clone()).get("/v1/readiness").await.unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(log.seen.lock().unwrap().len(), 1);
        // the constructor `HttpsClient::from_ca_file` uses (the probes; also proven by the CLI tests below)
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let conn = tokio_rustls::TlsConnector::from(tls::mgmt_client(vec![ca.clone()]).unwrap())
            .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(conn.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));

        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let e = tokio_rustls::TlsConnector::from(s3.clone())
            .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
            .await
            .unwrap_err();
        assert_eq!(
            received_alert(&e),
            Some(AlertDescription::AccessDenied),
            "{e}"
        );
        assert_eq!(log.seen.lock().unwrap().len(), 1);

        assert!(s3.alpn_protocols.is_empty());
    });
}

// Deny: a token file with group or other access is refused before any connection, and the refusal shows no token.
#[test]
fn the_probes_cli_refuses_a_0644_token_file_before_connecting() {
    let srv = server_rt();
    let (port, ca, log) = srv.block_on(serve(agent));
    let dir = scratch("t644");
    let (code, out, err) = run_cli(&cli_config(&dir, port, &ca, 0o644));
    assert_eq!(code, 2, "stdout {out:?} stderr {err:?}");
    assert!(err.contains("0644") && err.contains("0600"), "{err}");
    assert!(out.is_empty(), "{out}");
    assert!(!out.contains(TOKEN) && !err.contains(TOKEN));
    assert_eq!(log.accepted.load(Ordering::SeqCst), 0, "it connected");
}

// Allow: the same token at 0600 is read and sent as the bearer on the readiness route, and it is in no output.
#[test]
fn the_probes_cli_reads_a_0600_token_and_never_shows_it() {
    let srv = server_rt();
    let (port, ca, log) = srv.block_on(serve(agent));
    let dir = scratch("t600");
    let (code, out, err) = run_cli(&cli_config(&dir, port, &ca, 0o600));
    // the other six probes are not configured, so the run is still NoData (exit 1), never a pass
    assert_eq!(code, 1, "stdout {out:?} stderr {err:?}");
    assert!(out.contains("agent-readiness healthy"), "{out}");
    assert!(
        out.contains("probes: 6 not healthy; the run would be NoData"),
        "{out}"
    );
    assert!(!out.contains(TOKEN) && !err.contains(TOKEN), "{out}{err}");
    assert!(!out.contains("LOOPBACKSESSION") && !err.contains("LOOPBACKSESSION"));
    let seen = log.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(
        (seen[0].method.as_str(), seen[0].target.as_str()),
        ("GET", "/v1/readiness")
    );
    assert_eq!(
        seen[0].authorization.as_deref(),
        Some(format!("Bearer {TOKEN}").as_str())
    );
}

// Deny (WP-D4-02 task 2): a member's token file with group or other access is refused before any connection, by the
// CLI and by the `scenario run --probes` hook, and the refusal shows no token.
#[test]
fn a_members_0644_token_file_is_refused_before_connecting() {
    let srv = server_rt();
    let (port, ca, log) = srv.block_on(serve(agent));
    let dir = scratch("m644");
    let cfg = member_cli_config(&dir, port, &ca, 0o644);
    let (code, out, err) = run_cli(&cfg);
    assert_eq!(code, 2, "stdout {out:?} stderr {err:?}");
    assert!(err.contains("card-a") && err.contains("0600"), "{err}");
    assert!(out.is_empty(), "{out}");
    assert!(!out.contains(TOKEN) && !err.contains(TOKEN));
    let hook = nv_stx_scenarios::probes::host_probes(std::fs::read_to_string(&cfg).unwrap());
    let Err(e) = hook else {
        panic!("the hook accepted a 0644 member token");
    };
    assert!(e.contains("0600") && !e.contains(TOKEN), "{e}");
    assert_eq!(log.accepted.load(Ordering::SeqCst), 0, "it connected");
}

// Allow: the member's token at 0600 is sent as the bearer on its readiness route, the record is
// `agent-readiness@card-a`, the hook records it too, and the token is in no output.
#[test]
fn a_members_0600_token_reaches_its_agent_and_is_never_shown() {
    let srv = server_rt();
    let (port, ca, log) = srv.block_on(serve(agent));
    let dir = scratch("m600");
    let cfg = member_cli_config(&dir, port, &ca, 0o600);
    let (code, out, err) = run_cli(&cfg);
    // the member's thermal and clock probes and every cluster probe are not configured: NoData (exit 1), never a pass
    assert_eq!(code, 1, "stdout {out:?} stderr {err:?}");
    assert!(out.contains("agent-readiness@card-a healthy"), "{out}");
    assert!(
        out.contains("thermal-guard@card-a unreachable: not configured"),
        "{out}"
    );
    assert!(
        out.contains("probes: 11 not healthy; the run would be NoData"),
        "{out}"
    );
    assert!(
        out.contains("topology: single member (card-a): development only"),
        "{out}"
    );
    assert!(!out.contains(TOKEN) && !err.contains(TOKEN), "{out}{err}");
    let seen = log.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(
        (seen[0].method.as_str(), seen[0].target.as_str()),
        ("GET", "/v1/readiness")
    );
    assert_eq!(
        seen[0].authorization.as_deref(),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    // `scenario run --probes`: the member's records join the run's
    let hook = nv_stx_scenarios::probes::host_probes(std::fs::read_to_string(&cfg).unwrap())
        .expect("a 0600 member token");
    let recs = rt().block_on((hook.0)());
    let ready = recs
        .iter()
        .find(|r| r.name == "agent-readiness@card-a")
        .expect("the member's readiness record");
    assert_eq!(ready.result, ProbeResult::Healthy {});
    assert_eq!(gate(&recs), Some(Outcome::NoData));
    assert_eq!(log.seen.lock().unwrap().len(), 2);
}
