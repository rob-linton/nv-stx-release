//! Listener census and TLS probe matrix (WP-M0-11 task 2a; `tests/benchmarks/m0/tikv-pd-METHOD.md` §4 row 2a;
//! CT-ID-24, TiKV/PD half; SEAM-13 `meta-mtls-v1`).
//!
//! The census lists every TCP listener the spawned PD and TiKV processes hold (from `/proc/net/tcp{,6}` and each
//! PID's socket descriptors, so PD's ephemeral listeners are included). Every listener is probed with the four
//! client identities of the method: (a) none, (b) an `svc` leaf, (c) an expired `meta` leaf, (d) a valid `meta` leaf;
//! and (e) a plaintext HTTP/2 preface without TLS, so a listener that serves plaintext cannot hide behind a TLS reset.
//! The server decides; this module only reports what happened. The pass rule is the method's: only (d) succeeds on
//! every listener. "Succeeds" is the TLS decision: the handshake completed and the server sent no alert, then
//! answered or closed the session cleanly (`close_notify`). An outcome that does not show a decision (a timeout, a
//! transport error, (d) not accepted) is NO DATA, never a failure.
//!
//! Every config is built on the aws-lc-rs provider (SEAM-01 INV-WS-52) and offers TLS 1.3 and 1.2: `meta-mtls-v1` is
//! 1.3, with 1.2 "only if the pinned TiKV/PD build requires it (qualify in M0)", and the negotiated version of each
//! accepted session is recorded, so this run is that qualification. (The `tls12` feature is already on in this
//! crate's rustls: tonic, under the vendored tikv-client, enables it.)

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};

// siblings by `super`, not `crate`: nv-stx-storage's derived-output e2e test includes these modules below its crate root
use super::pki::{Leaf, RunPki, sha256_hex};

/// Per-step socket timeout of one probe (connect, handshake read, response read).
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

/// The four client identities of method §4 row 2a, and the plaintext case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Case {
    NoCert,
    SvcLeaf,
    ExpiredMeta,
    ValidMeta,
    /// No TLS at all: the HTTP/2 preface in plaintext (a refusal case like (a)).
    Plaintext,
}

impl Case {
    pub(crate) const ALL: [Case; 5] = [
        Case::NoCert,
        Case::SvcLeaf,
        Case::ExpiredMeta,
        Case::ValidMeta,
        Case::Plaintext,
    ];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Case::NoCert => "a-no-client-cert",
            Case::SvcLeaf => "b-svc-leaf",
            Case::ExpiredMeta => "c-expired-meta-leaf",
            Case::ValidMeta => "d-valid-meta-leaf",
            Case::Plaintext => "e-plaintext-h2",
        }
    }
}

/// What one connection showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The handshake completed with no alert, and the server answered (`bytes` > 0) or closed the session cleanly
    /// (`close_notify`, `bytes` = 0). For (e): the listener answered the plaintext preface with HTTP/2 SETTINGS.
    Accepted {
        alpn: Option<String>,
        version: String,
        suite: String,
        group: Option<String>,
        peer_sha256: Option<String>,
        bytes: usize,
        /// The reply's first line when it is printable text (an HTTP status line), at most 80 characters.
        head: Option<String>,
    },
    /// The server refused: a TLS alert (during the handshake, or right after it, which is how TLS 1.3 servers reject
    /// a client certificate), a reset or an unclean close; for (e), anything but HTTP/2 SETTINGS.
    Refused {
        stage: &'static str,
        alert: Option<String>,
        detail: String,
    },
    /// The listener does not speak TLS (a plaintext reply or a malformed record).
    NotTls { detail: String },
    /// Neither an alert nor a reply before the timeout: no decision was observed.
    Silent { stage: &'static str },
    /// The probe could not reach a decision point (connect error, or the probe rejected the server's certificate).
    Transport { detail: String },
}

impl Outcome {
    pub(crate) fn accepted(&self) -> bool {
        matches!(self, Outcome::Accepted { .. })
    }

    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Outcome::Accepted { .. } => "accepted",
            Outcome::Refused { .. } => "refused",
            Outcome::NotTls { .. } => "not-tls",
            Outcome::Silent { .. } => "silent",
            Outcome::Transport { .. } => "transport",
        }
    }

    pub(crate) fn to_json(&self) -> serde_json::Value {
        let mut v = match self {
            Outcome::Accepted {
                alpn,
                version,
                suite,
                group,
                peer_sha256,
                bytes,
                head,
            } => {
                serde_json::json!({"alpn": alpn, "version": version, "suite": suite, "group": group,
                "peer_cert_sha256": peer_sha256, "response_bytes": bytes, "response_head": head,
                "reply": if *bytes > 0 { "data" } else { "close_notify" }})
            }
            Outcome::Refused {
                stage,
                alert,
                detail,
            } => serde_json::json!({"stage": stage, "alert": alert, "detail": detail}),
            Outcome::NotTls { detail } | Outcome::Transport { detail } => {
                serde_json::json!({"detail": detail})
            }
            Outcome::Silent { stage } => serde_json::json!({"stage": stage}),
        };
        v["outcome"] = serde_json::json!(self.kind());
        v
    }
}

/// The verdict of one listener, or of the run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Pass,
    Fail(String),
    NoData(String),
}

impl Verdict {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Verdict::Pass => "pass",
            Verdict::Fail(_) => "fail",
            Verdict::NoData(_) => "no-data",
        }
    }

    pub(crate) fn reason(&self) -> Option<&str> {
        match self {
            Verdict::Pass => None,
            Verdict::Fail(r) | Verdict::NoData(r) => Some(r),
        }
    }
}

/// Method §4 row 2a for one listener: a refusal-case acceptance or a non-TLS listener fails it; otherwise anything
/// that hides the decision (a missing case, silence, a transport error, the positive control (d) not accepted) is NO
/// DATA; otherwise it passes.
pub(crate) fn listener_verdict(results: &[(Case, Outcome)]) -> Verdict {
    for (c, o) in results {
        if *c != Case::ValidMeta && o.accepted() {
            // SEAM-13 INV-ID-25: only `meta` holders reach TiKV/PD; a listener that serves anyone else fails
            return Verdict::Fail(format!("{} was accepted", c.name()));
        }
        if let Outcome::NotTls { detail } = o {
            return Verdict::Fail(format!("{}: not TLS ({detail})", c.name()));
        }
    }
    for c in Case::ALL {
        match results.iter().find(|(x, _)| *x == c) {
            None => return Verdict::NoData(format!("{} not probed", c.name())),
            Some((_, Outcome::Silent { stage })) => {
                return Verdict::NoData(format!("{}: no decision seen ({stage})", c.name()));
            }
            Some((_, Outcome::Transport { detail })) => {
                return Verdict::NoData(format!("{}: {detail}", c.name()));
            }
            Some(_) => {}
        }
    }
    match results.iter().find(|(c, _)| *c == Case::ValidMeta) {
        Some((_, o)) if o.accepted() => Verdict::Pass,
        _ => Verdict::NoData("positive control (d) was not accepted".into()),
    }
}

/// SEAM-13 OD-ID-16 (CT-ID-24): a listener outside the TiKV/PD service ports (PD's `proxy.go` loopback listeners) must
/// be bound to loopback and serve nothing: every case, plaintext included, refused or reset. An acceptance, a non-TLS
/// listener or a non-loopback bind fails; silence or a transport error hides the answer (NO DATA).
pub(crate) fn serves_nothing_verdict(loopback_only: bool, results: &[(Case, Outcome)]) -> Verdict {
    if !loopback_only {
        return Verdict::Fail("a non-service listener is not bound to loopback".into());
    }
    if let Some((c, _)) = results
        .iter()
        .find(|(_, o)| o.accepted() || matches!(o, Outcome::NotTls { .. }))
    {
        return Verdict::Fail(format!(
            "{} was served by a listener that must serve nothing",
            c.name()
        ));
    }
    for c in Case::ALL {
        match results.iter().find(|(x, _)| *x == c) {
            Some((_, Outcome::Refused { .. })) => {}
            Some((_, o)) => return Verdict::NoData(format!("{}: {}", c.name(), o.kind())),
            None => return Verdict::NoData(format!("{} not probed", c.name())),
        }
    }
    Verdict::Pass
}

/// The run verdict: every expected port must be in the census; any failing listener fails the run; otherwise any NO
/// DATA listener makes the run NO DATA; otherwise it passes.
pub(crate) fn run_verdict(listeners: &[(SocketAddr, Verdict)], expected_ports: &[u16]) -> Verdict {
    if let Some((a, v)) = listeners
        .iter()
        .find(|(_, v)| matches!(v, Verdict::Fail(_)))
    {
        return Verdict::Fail(format!("{a}: {}", v.reason().unwrap_or("")));
    }
    for p in expected_ports {
        if !listeners.iter().any(|(a, _)| a.port() == *p) {
            return Verdict::NoData(format!("the census has no listener on port {p}"));
        }
    }
    if let Some((a, v)) = listeners
        .iter()
        .find(|(_, v)| matches!(v, Verdict::NoData(_)))
    {
        return Verdict::NoData(format!("{a}: {}", v.reason().unwrap_or("")));
    }
    Verdict::Pass
}

/// Client configurations for the four cases plus the health probe (case (d)'s identity, HTTP/1.1 only).
pub(crate) struct Clients {
    cases: Vec<(Case, Arc<ClientConfig>)>,
    pub(crate) health: Arc<ClientConfig>,
    /// Case (a)'s identity (no certificate) with HTTP/1.1 only: the status-endpoint census.
    pub(crate) anonymous_http1: Arc<ClientConfig>,
}

impl Clients {
    /// The probe trusts only the run's `meta` CA for the server's certificate.
    pub(crate) fn new(pki: &RunPki) -> Result<Self, String> {
        let alpn = [b"h2".to_vec(), b"http/1.1".to_vec()];
        let mk = |leaf: Option<&Leaf>| client_config(&pki.meta_ca_der, leaf, &alpn);
        Ok(Self {
            cases: vec![
                (Case::NoCert, mk(None)?),
                (Case::SvcLeaf, mk(Some(&pki.client_svc))?),
                (Case::ExpiredMeta, mk(Some(&pki.client_meta_expired))?),
                (Case::ValidMeta, mk(Some(&pki.client_meta))?),
            ],
            health: client_config(
                &pki.meta_ca_der,
                Some(&pki.client_meta),
                &[b"http/1.1".to_vec()],
            )?,
            anonymous_http1: client_config(&pki.meta_ca_der, None, &[b"http/1.1".to_vec()])?,
        })
    }

    pub(crate) fn get(&self, c: Case) -> Option<Arc<ClientConfig>> {
        self.cases
            .iter()
            .find(|(x, _)| *x == c)
            .map(|(_, cfg)| Arc::clone(cfg))
    }

    /// Probes `addr` as case `c`: (a)-(d) over TLS with that identity, (e) in plaintext.
    pub(crate) fn probe(&self, addr: SocketAddr, c: Case) -> Outcome {
        match (c, self.get(c)) {
            (Case::Plaintext, _) => probe_plain(addr),
            (_, Some(cfg)) => probe(addr, cfg),
            (_, None) => Outcome::Transport {
                detail: format!("no client for {}", c.name()),
            },
        }
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub(crate) fn roots(ca_der: &[u8]) -> Result<RootCertStore, String> {
    let mut r = RootCertStore::empty();
    r.add(CertificateDer::from(ca_der.to_vec()))
        .map_err(|e| format!("trust anchor: {e}"))?;
    Ok(r)
}

pub(crate) fn key_der(leaf: &Leaf) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8.clone()))
}

/// A TLS 1.3/1.2 client on the aws-lc-rs provider that trusts `ca_der` and presents `leaf` (or no certificate). The
/// server picks the version; the accepted outcome records it.
pub(crate) fn client_config(
    ca_der: &[u8],
    leaf: Option<&Leaf>,
    alpn: &[Vec<u8>],
) -> Result<Arc<ClientConfig>, String> {
    let b = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots(ca_der)?);
    let mut c = match leaf {
        None => b.with_no_client_auth(),
        Some(l) => b
            .with_client_auth_cert(vec![CertificateDer::from(l.cert_der.clone())], key_der(l))
            .map_err(|e| e.to_string())?,
    };
    c.alpn_protocols = alpn.to_vec();
    Ok(Arc::new(c))
}

/// The HTTP/2 client connection preface and an empty SETTINGS frame (RFC 9113 §3.4): a gRPC server answers with its
/// own SETTINGS frame.
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
const HTTP1_GET: &[u8] = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";

/// The TCP connection and a fresh client session; the error is the transport detail.
fn open(addr: SocketAddr, cfg: Arc<ClientConfig>) -> Result<(TcpStream, ClientConnection), String> {
    let sock =
        TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).map_err(|e| format!("connect: {e}"))?;
    let _ = sock.set_read_timeout(Some(PROBE_TIMEOUT));
    let _ = sock.set_write_timeout(Some(PROBE_TIMEOUT));
    let conn = ClientConnection::new(cfg, ServerName::IpAddress(addr.ip().into()))
        .map_err(|e| format!("client: {e}"))?;
    Ok((sock, conn))
}

/// Connects to `addr` with `cfg`, completes the handshake, sends one request (the h2 preface when `h2` was
/// negotiated, else an HTTP/1.1 GET) and reports what the server did.
pub(crate) fn probe(addr: SocketAddr, cfg: Arc<ClientConfig>) -> Outcome {
    probe_request(addr, cfg, None)
}

/// The status-endpoint census paths (OD-ID-16 qualification, nv-stx's list plus the root): which of them a client
/// with no certificate can reach on a listener that accepted case (a). Only the status line is recorded.
pub(crate) const STATUS_PATHS: &[&str] = &[
    "/",
    "/metrics",
    "/status",
    "/config",
    "/debug/pprof/heap",
    "/debug/pprof/profile?seconds=1",
    "/engine_type",
];

/// GETs each of `paths` on `addr` with `cfg` (an HTTP/1.1-only client), one connection per path.
pub(crate) fn endpoint_census(
    addr: SocketAddr,
    cfg: &Arc<ClientConfig>,
    paths: &[&str],
) -> Vec<(String, Outcome)> {
    paths
        .iter()
        .map(|p| {
            let req = format!("GET {p} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
            (
                (*p).to_string(),
                probe_request(addr, Arc::clone(cfg), Some(req.as_bytes())),
            )
        })
        .collect()
}

/// [`probe`] with an explicit request (`None`: the h2 preface or `GET /` by the negotiated ALPN).
pub(crate) fn probe_request(
    addr: SocketAddr,
    cfg: Arc<ClientConfig>,
    request: Option<&[u8]>,
) -> Outcome {
    let (mut sock, mut conn) = match open(addr, cfg) {
        Ok(x) => x,
        Err(detail) => return Outcome::Transport { detail },
    };
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut sock) {
            return classify(&e, "handshake");
        }
    }
    let req = match request {
        Some(r) => r,
        None if conn.alpn_protocol() == Some(b"h2") => H2_PREFACE,
        None => HTTP1_GET,
    };
    let mut buf = [0u8; 512];
    let r = {
        let mut s = rustls::Stream::new(&mut conn, &mut sock);
        match s.write_all(req).and_then(|()| s.flush()) {
            Err(e) => Err(e),
            Ok(()) => s.read(&mut buf),
        }
    };
    match r {
        // Ok(0) is a clean close (`close_notify`) with no alert: the server took the session and closed it at the
        // application layer (a TLS server refusing a certificate sends an alert, RFC 8446 §4.4.2.4, §6.2). It counts
        // as accepted, so for (a)-(c) it fails the listener rather than hiding behind the missing reply.
        Ok(n) => Outcome::Accepted {
            alpn: conn
                .alpn_protocol()
                .map(|a| String::from_utf8_lossy(a).into_owned()),
            version: conn
                .protocol_version()
                .map(|v| format!("{v:?}"))
                .unwrap_or_default(),
            suite: conn
                .negotiated_cipher_suite()
                .map(|s| format!("{:?}", s.suite()))
                .unwrap_or_default(),
            group: conn
                .negotiated_key_exchange_group()
                .map(|g| format!("{:?}", g.name())),
            peer_sha256: conn
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| sha256_hex(c.as_ref())),
            bytes: n,
            head: text_head(buf.get(..n).unwrap_or_default()),
        },
        Err(e) => classify(&e, "after-handshake"),
    }
}

/// The first line of `reply` if it is printable ASCII (an HTTP status line), at most 80 characters; `None` for binary
/// replies such as HTTP/2 frames.
fn text_head(reply: &[u8]) -> Option<String> {
    let line = reply.split(|b| *b == b'\n').next()?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.is_empty() || !line.iter().all(|b| (0x20..0x7f).contains(b)) {
        return None;
    }
    Some(String::from_utf8_lossy(line.get(..line.len().min(80))?).into_owned())
}

/// Maps an I/O error from the TLS stream to an outcome. Only a server-side decision counts as `Refused`; a probe that
/// rejected the server's own certificate saw no client-certificate decision, so it is `Transport` (NO DATA).
fn classify(e: &std::io::Error, stage: &'static str) -> Outcome {
    use std::io::ErrorKind as K;
    if let Some(t) = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
        return match t {
            rustls::Error::AlertReceived(a) => Outcome::Refused {
                stage,
                alert: Some(format!("{a:?}")),
                detail: t.to_string(),
            },
            rustls::Error::InvalidMessage(_) => Outcome::NotTls {
                detail: t.to_string(),
            },
            rustls::Error::InvalidCertificate(_) => Outcome::Transport {
                detail: format!("the probe rejected the server certificate: {t}"),
            },
            _ => Outcome::Refused {
                stage,
                alert: None,
                detail: t.to_string(),
            },
        };
    }
    match e.kind() {
        K::WouldBlock | K::TimedOut => Outcome::Silent { stage },
        K::ConnectionReset | K::ConnectionAborted | K::UnexpectedEof | K::BrokenPipe => {
            Outcome::Refused {
                stage,
                alert: None,
                detail: e.to_string(),
            }
        }
        _ => Outcome::Transport {
            detail: e.to_string(),
        },
    }
}

/// True when `reply` begins with an HTTP/2 SETTINGS frame on stream 0, the server preface an HTTP/2 server sends
/// (RFC 9113 §3.4; frame header: 24-bit length, type 0x04, flags, 31-bit stream 0).
fn is_h2_settings(reply: &[u8]) -> bool {
    reply.len() >= 9 && reply.get(3) == Some(&0x04) && reply.get(5..9) == Some(&[0, 0, 0, 0][..])
}

/// Case (e): the HTTP/2 preface in plaintext. `Accepted` only when the listener answers with HTTP/2 SETTINGS, i.e. it
/// serves HTTP/2 without TLS; a TLS alert, an HTTP/1 error page, a close or a reset is `Refused`.
pub(crate) fn probe_plain(addr: SocketAddr) -> Outcome {
    let mut sock = match TcpStream::connect_timeout(&addr, PROBE_TIMEOUT) {
        Ok(s) => s,
        Err(e) => {
            return Outcome::Transport {
                detail: format!("connect: {e}"),
            };
        }
    };
    let _ = sock.set_read_timeout(Some(PROBE_TIMEOUT));
    let _ = sock.set_write_timeout(Some(PROBE_TIMEOUT));
    let mut buf = [0u8; 64];
    let r = sock
        .write_all(H2_PREFACE)
        .and_then(|()| sock.read(&mut buf));
    match r {
        Ok(n) if is_h2_settings(buf.get(..n).unwrap_or_default()) => Outcome::Accepted {
            alpn: Some("h2c".into()),
            version: "plaintext".into(),
            suite: String::new(),
            group: None,
            peer_sha256: None,
            bytes: n,
            head: None,
        },
        Ok(n) => Outcome::Refused {
            stage: "plaintext",
            alert: None,
            detail: format!(
                "no HTTP/2 SETTINGS; first bytes {}",
                buf.get(..n.min(16))
                    .unwrap_or_default()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ),
        },
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Outcome::Silent { stage: "plaintext" }
        }
        Err(e) => Outcome::Refused {
            stage: "plaintext",
            alert: None,
            detail: e.to_string(),
        },
    }
}

/// `GET path` over TLS with `cfg` (HTTP/1.0, `Connection: close`); the body on a 200, else `None`. Used by the
/// harness-health probe of a TLS cluster: any transport, TLS or HTTP failure reads unhealthy.
pub(crate) fn tls_http_get(addr: SocketAddr, path: &str, cfg: Arc<ClientConfig>) -> Option<String> {
    tls_http(
        addr,
        format!("GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").as_bytes(),
        cfg,
    )
}

/// One HTTP/1.0 POST of the JSON `body` over TLS with `cfg`; the body of a 200 answer, else `None` (D37 S18: PD's
/// region split). Used by `tests/tikv_authority.rs` only; the example's `authority` mode runs no split.
#[allow(dead_code)]
pub(crate) fn tls_http_post(
    addr: SocketAddr,
    path: &str,
    body: &str,
    cfg: Arc<ClientConfig>,
) -> Option<String> {
    tls_http(
        addr,
        format!(
            "POST {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
        cfg,
    )
}

fn tls_http(addr: SocketAddr, request: &[u8], cfg: Arc<ClientConfig>) -> Option<String> {
    tls_http_why(addr, request, cfg, 4 << 20).ok()
}

/// [`tls_http_get`] with the reason a request got no 200 (its status line and the start of its answer).
#[allow(dead_code)]
pub(crate) fn tls_http_get_why(
    addr: SocketAddr,
    path: &str,
    cfg: Arc<ClientConfig>,
) -> Result<String, String> {
    tls_http_why(
        addr,
        format!("GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").as_bytes(),
        cfg,
        4 << 20,
    )
}

/// [`tls_http_post`] with the reason a request got no 200 (its status line and the start of its answer).
#[allow(dead_code)]
pub(crate) fn tls_http_post_why(
    addr: SocketAddr,
    path: &str,
    body: &str,
    cfg: Arc<ClientConfig>,
) -> Result<String, String> {
    tls_http_why(
        addr,
        format!(
            "POST {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
        cfg,
        4 << 20,
    )
}

/// [`tls_http_post_why`] that waits up to `read` for the answer instead of [`PROBE_TIMEOUT`]: for a request the server
/// answers only when its work is done (PD's region split answers when the split shows in its region cache).
#[allow(dead_code)]
pub(crate) fn tls_http_post_wait_why(
    addr: SocketAddr,
    path: &str,
    body: &str,
    cfg: Arc<ClientConfig>,
    read: Duration,
) -> Result<String, String> {
    tls_http_why_read(
        addr,
        format!(
            "POST {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
        cfg,
        4 << 20,
        Some(read),
    )
}

fn tls_http_why(
    addr: SocketAddr,
    request: &[u8],
    cfg: Arc<ClientConfig>,
    cap: usize,
) -> Result<String, String> {
    tls_http_why_read(addr, request, cfg, cap, None)
}

/// [`tls_http_why`] with the read timeout `read` when given (else [`PROBE_TIMEOUT`]).
fn tls_http_why_read(
    addr: SocketAddr,
    request: &[u8],
    cfg: Arc<ClientConfig>,
    cap: usize,
    read: Option<Duration>,
) -> Result<String, String> {
    let (mut sock, mut conn) = open(addr, cfg)?;
    if let Some(read) = read {
        let _ = sock.set_read_timeout(Some(read));
    }
    let mut buf = Vec::new();
    {
        let mut s = rustls::Stream::new(&mut conn, &mut sock);
        s.write_all(request).map_err(|e| format!("send: {e}"))?;
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match s.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(chunk.get(..n).ok_or("read past the buffer")?);
                    if buf.len() > cap {
                        return Err(format!("answer over {cap} bytes"));
                    }
                }
                // a server that closes without close_notify still delivered its whole response
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(format!("read after {} bytes: {e}", buf.len())),
            }
        }
    }
    super::health::http_body(&buf).ok_or_else(|| {
        let status = String::from_utf8_lossy(buf.get(..buf.len().min(64)).unwrap_or_default())
            .lines()
            .next()
            .unwrap_or_default()
            .to_owned();
        // the start of the answer's body (PD's error text), for the caller's diagnosis
        let body = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .and_then(|i| buf.get(i + 4..))
            .unwrap_or_default();
        let body = String::from_utf8_lossy(body.get(..body.len().min(512)).unwrap_or_default());
        format!(
            "not a whole 200 answer ({} bytes, status line {status:?}, body {body:?})",
            buf.len()
        )
    })
}

/// One listener of a spawned process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Listener {
    pub(crate) process: String,
    pub(crate) bind: SocketAddr,
}

impl Listener {
    /// The address to connect to: an IPv4-mapped IPv6 bind (`::ffff:a.b.c.d`, how TiKV's dual-stack socket shows in
    /// `/proc/net/tcp6`) is its IPv4 address, and an unspecified bind (`0.0.0.0`, `::`) is probed on loopback.
    pub(crate) fn target(&self) -> SocketAddr {
        let port = self.bind.port();
        match self.bind.ip().to_canonical() {
            IpAddr::V4(a) if a.is_unspecified() => SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            IpAddr::V6(a) if a.is_unspecified() => SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
            ip => SocketAddr::new(ip, port),
        }
    }

    pub(crate) fn loopback_only(&self) -> bool {
        self.bind.ip().to_canonical().is_loopback()
    }
}

/// `(inode, local address)` of every LISTEN row (state `0A`) of `/proc/net/tcp` (`v6` false) or `/proc/net/tcp6`.
/// Addresses are printed as native-endian 32-bit words; ports as big-endian hex.
pub(crate) fn parse_proc_net(text: &str, v6: bool) -> Vec<(u64, SocketAddr)> {
    let word = |h: &str| u32::from_str_radix(h, 16).ok().map(u32::to_ne_bytes);
    let mut out = Vec::new();
    for l in text.lines().skip(1) {
        let f: Vec<&str> = l.split_whitespace().collect();
        let (Some(local), Some(st), Some(inode)) = (f.get(1), f.get(3), f.get(9)) else {
            continue;
        };
        if *st != "0A" {
            continue;
        }
        let Some((ip, port)) = local.split_once(':') else {
            continue;
        };
        let (Ok(port), Ok(inode)) = (u16::from_str_radix(port, 16), inode.parse::<u64>()) else {
            continue;
        };
        let ip = if v6 {
            if ip.len() != 32 {
                continue;
            }
            let mut b = [0u8; 16];
            let mut ok = true;
            for (i, chunk) in b.chunks_mut(4).enumerate() {
                match ip.get(i * 8..i * 8 + 8).and_then(word) {
                    Some(w) => chunk.copy_from_slice(&w),
                    None => ok = false,
                }
            }
            if !ok {
                continue;
            }
            IpAddr::V6(Ipv6Addr::from(b))
        } else {
            match word(ip) {
                Some(w) if ip.len() == 8 => IpAddr::V4(Ipv4Addr::from(w)),
                _ => continue,
            }
        };
        out.push((inode, SocketAddr::new(ip, port)));
    }
    out
}

/// Socket inodes held by `pid` (from its `fd` links `socket:[N]`).
fn socket_inodes(pid: u32) -> Result<Vec<u64>, String> {
    let dir = format!("/proc/{pid}/fd");
    let mut v = Vec::new();
    for e in std::fs::read_dir(&dir).map_err(|e| format!("{dir}: {e}"))? {
        let Ok(e) = e else { continue };
        if let Ok(t) = std::fs::read_link(e.path()) {
            let t = t.to_string_lossy();
            if let Some(n) = t
                .strip_prefix("socket:[")
                .and_then(|r| r.strip_suffix(']'))
                .and_then(|n| n.parse().ok())
            {
                v.push(n);
            }
        }
    }
    Ok(v)
}

/// Every TCP listener held by the given processes, sorted by port.
pub(crate) fn census(pids: &[(String, u32)]) -> Result<Vec<Listener>, String> {
    let mut rows = Vec::new();
    for (path, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        if let Ok(t) = std::fs::read_to_string(path) {
            rows.extend(parse_proc_net(&t, v6));
        }
    }
    let mut out = Vec::new();
    for (name, pid) in pids {
        for i in socket_inodes(*pid)? {
            for (_, a) in rows.iter().filter(|(ri, _)| *ri == i) {
                out.push(Listener {
                    process: name.clone(),
                    bind: *a,
                });
            }
        }
    }
    out.sort_by_key(|l| (l.bind.port(), l.bind.is_ipv6()));
    out.dedup();
    Ok(out)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;
    use rustls::ServerConfig;
    use rustls::server::WebPkiClientVerifier;
    use std::net::TcpListener;

    /// What a test server checks about client certificates.
    enum Auth<'a> {
        /// `WebPkiClientVerifier` over this CA: a client certificate is required and validated (webpki decides).
        Require(&'a [u8]),
        /// No client authentication at all (falsification: a listener that serves anyone).
        None,
    }

    /// How a test server answers an accepted session.
    #[derive(Clone, Copy)]
    enum Reply {
        /// Read the request, answer with an HTTP/1.1 200.
        Http200,
        /// Complete the handshake, then send `close_notify` without reading or answering.
        CloseNotify,
        /// `GET /metrics` gets a 200, every other path a 404 (the endpoint-census oracle).
        ByPath,
    }

    const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

    /// A TLS 1.3 server on loopback presenting `leaf` (chained to the run's `meta` CA) that answers every accepted
    /// connection with an HTTP/1.1 200. It serves until the test process exits, one thread per connection.
    ///
    /// Never a fixed number of connections: tests run in parallel, and a sibling's probe can reach this listener (a
    /// freed port handed out again). A server that stopped after `n` accepts lost its own test's connections to such a
    /// probe (main's aarch64 ci, 4 November 2026). Holding the listener for the process's lifetime also keeps its port
    /// out of reuse, and a thread per connection keeps a silent stray connection from stalling the next one.
    fn tls_server(leaf: &Leaf, auth: Auth<'_>) -> SocketAddr {
        tls_server_with(leaf, auth, TLS13, Reply::Http200)
    }

    fn tls_server_with(
        leaf: &Leaf,
        auth: Auth<'_>,
        versions: &[&'static rustls::SupportedProtocolVersion],
        reply: Reply,
    ) -> SocketAddr {
        let prov = provider();
        let b = ServerConfig::builder_with_provider(Arc::clone(&prov))
            .with_protocol_versions(versions)
            .unwrap();
        let b = match auth {
            Auth::Require(ca) => b.with_client_cert_verifier(
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots(ca).unwrap()), prov)
                    .build()
                    .unwrap(),
            ),
            Auth::None => b.with_no_client_auth(),
        };
        let mut cfg = b
            .with_single_cert(
                vec![CertificateDer::from(leaf.cert_der.clone())],
                key_der(leaf),
            )
            .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                let cfg = Arc::clone(&cfg);
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let Ok(mut c) = rustls::ServerConnection::new(cfg) else {
                        return;
                    };
                    match reply {
                        Reply::Http200 => {
                            let mut st = rustls::Stream::new(&mut c, &mut s);
                            let mut buf = [0u8; 256];
                            // a refused client certificate surfaces here; rustls writes the alert before returning
                            if st.read(&mut buf).is_ok() {
                                let _ =
                                    st.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
                                let _ = st.flush();
                            }
                        }
                        Reply::ByPath => {
                            let mut st = rustls::Stream::new(&mut c, &mut s);
                            let mut buf = [0u8; 256];
                            if let Ok(k) = st.read(&mut buf) {
                                let reply: &[u8] = if buf[..k].starts_with(b"GET /metrics ") {
                                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"
                                } else {
                                    b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n"
                                };
                                let _ = st.write_all(reply);
                                let _ = st.flush();
                            }
                        }
                        Reply::CloseNotify => {
                            while c.is_handshaking() {
                                if c.complete_io(&mut s).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    c.send_close_notify();
                    let _ = c.complete_io(&mut s);
                    // Close only after the client has: a socket closed with unread bytes in its receive queue (the
                    // client's request, which `CloseNotify` never reads) answers with a TCP RST, and the RST can
                    // reach the client before it reads close_notify ("Connection reset by peer" after the handshake;
                    // merge-queue units u746, u832, u1182, u1373, u1913). FIN after close_notify, then drain to EOF.
                    let _ = s.shutdown(std::net::Shutdown::Write);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut sink = [0u8; 1024];
                    while matches!(s.read(&mut sink), Ok(n) if n > 0) {}
                });
            }
        });
        addr
    }

    /// A plaintext listener that answers like an HTTP server (the falsification for "not TLS"). Like `tls_server`, it
    /// serves until the process exits, one thread per connection.
    fn plain_server() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf);
                    let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n");
                });
            }
        });
        addr
    }

    /// A plaintext HTTP/2 server: answers the h2 preface with a SETTINGS frame and drops anything else (as a plaintext
    /// gRPC server does with a TLS ClientHello). Like `tls_server`, it serves until the process exits.
    fn h2c_server() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                std::thread::spawn(move || {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = [0u8; 64];
                    if let Ok(k) = s.read(&mut buf)
                        && buf[..k].starts_with(b"PRI * HTTP/2.0")
                    {
                        let _ = s.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
                    }
                });
            }
        });
        addr
    }

    /// An address where nothing listens, deterministically: the returned listener holds `127.0.0.1:P` (the caller
    /// keeps it alive while it probes), and the probe goes to `127.0.0.2:P`. Every server in these tests binds
    /// `127.0.0.1` explicitly, and while our socket listens on `127.0.0.1:P` no wildcard `0.0.0.0:P` bind can succeed
    /// (Linux refuses a wildcard bind that overlaps a listening socket, even with `SO_REUSEADDR`), so the connect is
    /// refused. A freed port (bind, drop, probe) is not closed: a parallel test's server can be handed it.
    fn closed_addr() -> (TcpListener, SocketAddr) {
        let hold = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = hold.local_addr().unwrap().port();
        (hold, SocketAddr::from(([127, 0, 0, 2], port)))
    }

    /// The "nothing listening" probes must have been refused (an unrouted `127.0.0.2` would be another transport error
    /// and would let the tests pass while testing something else).
    fn all_refused(m: &[(Case, Outcome)]) -> bool {
        m.iter()
            .all(|(_, o)| matches!(o, Outcome::Transport { detail } if detail.contains("refused")))
    }

    fn matrix(pki: &RunPki, addr: SocketAddr) -> Vec<(Case, Outcome)> {
        let c = Clients::new(pki).unwrap();
        Case::ALL.iter().map(|k| (*k, c.probe(addr, *k))).collect()
    }

    /// Both halves through a real verifier: webpki (not this module) decides. PRESERVE: (d) is accepted over TLS 1.3
    /// and the served leaf is the server's; DENY: no certificate, a leaf of the other plane's CA, an expired leaf and
    /// a plaintext preface are each refused by the server. The listener passes.
    #[test]
    fn only_the_valid_meta_leaf_passes_a_verifying_listener() {
        let pki = RunPki::generate("t").unwrap();
        let addr = tls_server(&pki.server, Auth::Require(&pki.meta_ca_der));
        let m = matrix(&pki, addr);
        for (c, o) in &m {
            match c {
                Case::ValidMeta => match o {
                    Outcome::Accepted {
                        version,
                        peer_sha256,
                        bytes,
                        head,
                        ..
                    } => {
                        assert_eq!(head.as_deref(), Some("HTTP/1.1 200 OK"));
                        assert_eq!(version, "TLSv1_3");
                        assert_eq!(
                            peer_sha256.as_deref(),
                            Some(sha256_hex(&pki.server.cert_der).as_str())
                        );
                        assert!(*bytes > 0);
                    }
                    other => panic!("(d) not accepted: {other:?}"),
                },
                _ => assert!(matches!(o, Outcome::Refused { .. }), "{}: {o:?}", c.name()),
            }
        }
        assert_eq!(listener_verdict(&m), Verdict::Pass, "{m:?}");
    }

    /// Falsification (i): a listener without client authentication serves (a), so the listener fails.
    #[test]
    fn a_listener_that_serves_without_a_client_certificate_fails() {
        let pki = RunPki::generate("t").unwrap();
        let addr = tls_server(&pki.server, Auth::None);
        let m = matrix(&pki, addr);
        assert!(m[0].1.accepted(), "{m:?}");
        assert!(matches!(listener_verdict(&m), Verdict::Fail(r) if r.contains("a-no-client-cert")));
    }

    /// Falsification (i'): a listener that takes the session without a client certificate and then closes it cleanly
    /// (`close_notify`, no reply, no alert) has still accepted (a): the missing reply never hides it.
    #[test]
    fn a_clean_close_without_an_alert_counts_as_accepted() {
        let pki = RunPki::generate("t").unwrap();
        let addr = tls_server_with(&pki.server, Auth::None, TLS13, Reply::CloseNotify);
        let m = matrix(&pki, addr);
        assert!(
            matches!(m[0].1, Outcome::Accepted { bytes: 0, .. }),
            "{m:?}"
        );
        assert_eq!(m[0].1.to_json()["reply"], "close_notify");
        assert!(matches!(listener_verdict(&m), Verdict::Fail(r) if r.contains("a-no-client-cert")));
        // PRESERVE: the same clean close for (d) on a verifying listener is the positive control's acceptance
        let addr = tls_server_with(
            &pki.server,
            Auth::Require(&pki.meta_ca_der),
            TLS13,
            Reply::CloseNotify,
        );
        let m = matrix(&pki, addr);
        assert_eq!(listener_verdict(&m), Verdict::Pass, "{m:?}");
    }

    /// The clean-close listener never resets its client: 200 no-certificate probes against one `CloseNotify` server
    /// each read close_notify (accepted, 0 bytes), never "Connection reset by peer" (the RST of a socket closed with
    /// the client's request unread; units u746, u832, u1182, u1373, u1913).
    #[test]
    fn a_clean_close_listener_never_resets_its_client() {
        let pki = RunPki::generate("t").unwrap();
        let addr = tls_server_with(&pki.server, Auth::None, TLS13, Reply::CloseNotify);
        let c = Clients::new(&pki).unwrap();
        for i in 0..200 {
            let o = c.probe(addr, Case::NoCert);
            assert!(
                matches!(o, Outcome::Accepted { bytes: 0, .. }),
                "probe {i}: {o:?}"
            );
        }
    }

    /// Falsification (iv): a listener that drops every TLS hello but serves HTTP/2 in plaintext fails on (e), even
    /// though no TLS case was accepted.
    #[test]
    fn a_listener_serving_plaintext_h2_fails() {
        let pki = RunPki::generate("t").unwrap();
        let addr = h2c_server();
        let m = matrix(&pki, addr);
        assert!(m[..4].iter().all(|(_, o)| !o.accepted()), "{m:?}");
        assert!(m[4].1.accepted(), "{m:?}");
        assert!(matches!(listener_verdict(&m), Verdict::Fail(r) if r.contains("e-plaintext-h2")));
    }

    /// A TLS 1.2-only listener (meta-mtls-v1 allows 1.2 where the pinned build needs it) is judged like a 1.3 one,
    /// and the accepted session records the version it negotiated.
    #[test]
    fn a_tls12_only_verifying_listener_passes_and_records_its_version() {
        let pki = RunPki::generate("t").unwrap();
        let addr = tls_server_with(
            &pki.server,
            Auth::Require(&pki.meta_ca_der),
            &[&rustls::version::TLS12],
            Reply::Http200,
        );
        let m = matrix(&pki, addr);
        assert!(
            matches!(&m[3].1, Outcome::Accepted { version, .. } if version == "TLSv1_2"),
            "{m:?}"
        );
        assert_eq!(listener_verdict(&m), Verdict::Pass, "{m:?}");
    }

    /// OD-ID-16 qualification: the endpoint census reports, per path, exactly what an unauthenticated listener
    /// answers (oracle: a server that serves `/metrics` and 404s the rest); against a verifying listener every path is
    /// refused, so the census never invents an answer.
    #[test]
    fn endpoint_census_reports_what_each_path_answers() {
        let pki = RunPki::generate("t").unwrap();
        let c = Clients::new(&pki).unwrap();
        let n = STATUS_PATHS.len();
        let addr = tls_server_with(&pki.server, Auth::None, TLS13, Reply::ByPath);
        let got = endpoint_census(addr, &c.anonymous_http1, STATUS_PATHS);
        assert_eq!(got.len(), n);
        for (p, o) in &got {
            let want = if p == "/metrics" {
                "HTTP/1.1 200 OK"
            } else {
                "HTTP/1.1 404 Not Found"
            };
            assert!(
                matches!(o, Outcome::Accepted { head: Some(h), .. } if h == want),
                "{p}: {o:?}"
            );
        }
        // DENY half: a verifying listener answers no path to a client without a certificate
        let addr = tls_server(&pki.server, Auth::Require(&pki.meta_ca_der));
        let got = endpoint_census(addr, &c.anonymous_http1, STATUS_PATHS);
        assert!(got.iter().all(|(_, o)| !o.accepted()), "{got:?}");
    }

    /// SEAM-13 OD-ID-16: a PD proxy-style listener passes only when it is loopback-bound and refuses every case.
    /// PRESERVE: a server that resets everything passes. DENY: one that serves h2c fails; a non-loopback bind fails.
    /// A closed port is NO DATA.
    #[test]
    fn proxy_listeners_must_serve_nothing() {
        let pki = RunPki::generate("t").unwrap();
        let other = RunPki::generate("other").unwrap();
        // refuses every TLS case (trusts another CA) and the plaintext preface (rustls rejects it)
        let addr = tls_server(&pki.server, Auth::Require(&other.meta_ca_der));
        let m = matrix(&pki, addr);
        assert_eq!(serves_nothing_verdict(true, &m), Verdict::Pass, "{m:?}");
        assert!(matches!(
            serves_nothing_verdict(false, &m),
            Verdict::Fail(_)
        ));
        let addr = h2c_server();
        let m = matrix(&pki, addr);
        assert!(
            matches!(serves_nothing_verdict(true, &m), Verdict::Fail(r) if r.contains("e-plaintext-h2"))
        );
        let (_hold, addr) = closed_addr();
        let m = matrix(&pki, addr);
        assert!(all_refused(&m), "{m:?}");
        assert!(
            matches!(serves_nothing_verdict(true, &m), Verdict::NoData(_)),
            "{m:?}"
        );
    }

    /// Falsification (ii): a plaintext listener is not TLS, which fails the listener.
    #[test]
    fn a_plaintext_listener_fails() {
        let pki = RunPki::generate("t").unwrap();
        let addr = plain_server();
        let m = matrix(&pki, addr);
        assert!(matches!(m[0].1, Outcome::NotTls { .. }), "{m:?}");
        assert!(matches!(listener_verdict(&m), Verdict::Fail(r) if r.contains("not TLS")));
    }

    /// Falsification (iii): a listener that trusts some other CA refuses even (d); with the positive control refused
    /// the run cannot judge the case, so it is NO DATA, never a pass.
    #[test]
    fn a_refused_positive_control_is_no_data() {
        let pki = RunPki::generate("t").unwrap();
        let other = RunPki::generate("other").unwrap();
        let addr = tls_server(&pki.server, Auth::Require(&other.meta_ca_der));
        let m = matrix(&pki, addr);
        assert!(m.iter().all(|(_, o)| !o.accepted()), "{m:?}");
        assert!(
            matches!(listener_verdict(&m), Verdict::NoData(r) if r.contains("positive control"))
        );
    }

    /// Nothing listening is a transport outcome: NO DATA, never a refusal.
    #[test]
    fn nothing_listening_is_no_data() {
        let (_hold, addr) = closed_addr();
        let pki = RunPki::generate("t").unwrap();
        let m = matrix(&pki, addr);
        assert!(all_refused(&m), "{m:?}");
        assert!(matches!(m[3].1, Outcome::Transport { .. }), "{m:?}");
        assert!(matches!(listener_verdict(&m), Verdict::NoData(_)));
    }

    #[test]
    fn verdict_rules() {
        let acc = || Outcome::Accepted {
            alpn: None,
            version: String::new(),
            suite: String::new(),
            group: None,
            peer_sha256: None,
            bytes: 1,
            head: None,
        };
        let refused = || Outcome::Refused {
            stage: "handshake",
            alert: None,
            detail: String::new(),
        };
        let good: Vec<_> = Case::ALL
            .iter()
            .map(|c| {
                (
                    *c,
                    if *c == Case::ValidMeta {
                        acc()
                    } else {
                        refused()
                    },
                )
            })
            .collect();
        assert_eq!(listener_verdict(&good), Verdict::Pass);
        // each refusal case accepted fails, whatever else happened ((a), (b), (c) and the plaintext (e))
        for i in [0, 1, 2, 4] {
            let mut m = good.clone();
            m[i].1 = acc();
            assert!(matches!(listener_verdict(&m), Verdict::Fail(_)), "{i}");
        }
        // silence or a missing case hides the decision
        let mut m = good.clone();
        m[1].1 = Outcome::Silent { stage: "x" };
        assert!(matches!(listener_verdict(&m), Verdict::NoData(_)));
        assert!(matches!(listener_verdict(&good[..3]), Verdict::NoData(_)));
        // run level: an expected port missing from the census is NO DATA; a failing listener fails
        let a = |p| SocketAddr::from(([127, 0, 0, 1], p));
        let ok = vec![(a(2379), Verdict::Pass), (a(20160), Verdict::Pass)];
        assert_eq!(run_verdict(&ok, &[2379, 20160]), Verdict::Pass);
        assert!(
            matches!(run_verdict(&ok, &[2379, 20160, 20180]), Verdict::NoData(r) if r.contains("20180"))
        );
        let mut bad = ok.clone();
        bad.push((a(20180), Verdict::Fail("x".into())));
        assert!(matches!(
            run_verdict(&bad, &[2379, 20160, 20180]),
            Verdict::Fail(_)
        ));
        let mut nd = ok;
        nd.push((a(20180), Verdict::NoData("x".into())));
        assert!(matches!(run_verdict(&nd, &[2379]), Verdict::NoData(_)));
    }

    #[test]
    fn proc_net_parsing() {
        let v4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:094B 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0 100 0 0 10 0\n\
   1: 00000000:4E20 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4243 1 0 100 0 0 10 0\n\
   2: 0100007F:094B 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 4244 1 0 100 0 0 10 0\n";
        let r = parse_proc_net(v4, false);
        assert_eq!(
            r,
            vec![
                (4242, "127.0.0.1:2379".parse().unwrap()),
                (4243, "0.0.0.0:20000".parse().unwrap())
            ],
            "LISTEN rows only, native-endian address words"
        );
        let v6 = "  sl  local_address rem_address st\n\
   0: 00000000000000000000000001000000:4EAC 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 77 1\n";
        assert_eq!(
            parse_proc_net(v6, true),
            vec![(77, "[::1]:20140".parse().unwrap())]
        );
        let l = Listener {
            process: "pd-server".into(),
            bind: "0.0.0.0:2380".parse().unwrap(),
        };
        assert_eq!(l.target(), "127.0.0.1:2380".parse().unwrap());
        assert!(!l.loopback_only());
        // TiKV's dual-stack socket shows as an IPv4-mapped address in tcp6: probe (and name-check) its IPv4 form
        let mapped = "  sl  local_address rem_address st\n\
   0: 0000000000000000FFFF00000100007F:4EA0 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 78 1\n";
        let r = parse_proc_net(mapped, true);
        assert_eq!(r, vec![(78, "[::ffff:127.0.0.1]:20128".parse().unwrap())]);
        let t = Listener {
            process: "tikv-server".into(),
            bind: r[0].1,
        };
        assert_eq!(t.target(), "127.0.0.1:20128".parse().unwrap());
        assert!(t.loopback_only());
    }

    /// The census of this test process finds a listener it opened (the live `/proc` path, not only the parser).
    #[test]
    fn census_finds_an_own_listener() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let c = census(&[("self".into(), std::process::id())]).unwrap();
        assert!(
            c.iter().any(|x| x.bind.port() == port && x.loopback_only()),
            "{c:?}"
        );
    }
}
