//! WP-M0-14 task 1, P-13: browser WebTransport API qualification off card (WP-M0-14 design note §5.3, P-13). Test
//! tooling on the pinned stack (SEAM-18 OD-TEL-06 option (B)): it runs on the development workstation only, binds
//! 127.0.0.1 only, and qualifies **browser behaviour only**. It is never card, path or budget evidence (label
//! `workstation-browser-api`).
//!
//! A publisher stand-in serves WebTransport on 127.0.0.1 with a short-lived ECDSA P-256 certificate and applies the
//! SEAM-18 §3.22 session rules in order:
//! 1. `Origin` on the allowlist, else close `0x0105`; a native client sends no `Origin`;
//! 2. no ticket in the URL query, else close `0x0101`;
//! 3. a `hello` on the first bidirectional stream within 5 s, else close `0x0101` (SEAM-12 OD-NET-22 (a));
//! 4. a valid ticket, else close `0x0102` (expired) or `0x0101`;
//! 5. then `hello-ack` and NVTF datagrams at 30 Hz.
//!
//! A plain-HTTP page server on two loopback ports serves the test page (the second port is a foreign origin) and
//! collects the results.
//!
//! An in-process native client first checks every server rule (the positive control). Each installed browser (fixed
//! table: Chrome, Firefox) then runs headless in its own process group with a fresh profile, and the page records,
//! per case:
//! - whether the session was established;
//! - the close code it could observe;
//! - datagrams received and `maxDatagramSize`;
//! - `serverCertificateHashes` behaviour;
//! - whether a non-standard `headers` option reached the server (SEAM-12 OD-NET-22 (b)).
//!
//! `browser_wt_probe [--browsers chrome,firefox] [--timeout-s 60]` prints one JSON line per browser, a marker
//! `nv-stx-p13-browser:<name>:<version>:<verdict>` each, and `nv-stx-p13-done` (exit 0).
//! - Exit 1, `nv-stx-p13-fail:<what>`: the native control or a server rule failed (for example a datagram to a
//!   session that broke a rule).
//! - Exit 2, `nv-stx-p13-unhealthy:<reason>`: an installed browser produced no result or left a process behind (NO
//!   DATA for that browser).
//! - A browser not installed is `NOT_AVAILABLE`.
//! - A browser that does not behave as required is a measurement (`not-qualified:<why>`), never a probe failure.

#![forbid(unsafe_code)]
#![allow(clippy::print_stdout)] // a command-line probe reports its result lines on stdout (SEAM-01 §3.11)

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use nv_stx_telemetry::live::frames::{
    ClockState, Coverage, Entry, EntryKind, NvtfFrame, ProducerBlock, Unit, nvtf_flags,
};
use nv_stx_telemetry::live::traffic::{
    ByteBasis, CounterKey, KeyLevel, TrafficClass, TransferPurpose,
};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use web_transport_quinn::proto::ConnectRequest;

type Error = Box<dyn std::error::Error + Send + Sync>;

const ALPN_H3: &[u8] = b"h3";
const HELLO_WAIT: Duration = Duration::from_secs(5); // [PROPOSED] SEAM-18 §3.22: no valid hello in 5 s -> 0x0101
const STREAM_FOR: Duration = Duration::from_secs(10);
const PERIOD_NS: u64 = 33_333_333; // [ARCH] 30 Hz period (SEAM-18 §3.17)
const MAX_HELLO: usize = 4_096;
const MAX_RESULT: usize = 64 * 1024;
const HEAD_CAP: usize = 8 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const NVTF_LIMIT: usize = 1_100; // [PROPOSED] SEAM-18 §3.22 datagram payload
// close codes of SEAM-18 §3.22 [PROPOSED]
const CLOSE_TICKET_INVALID: u32 = 0x0101;
const CLOSE_TICKET_EXPIRED: u32 = 0x0102;
const CLOSE_ORIGIN_REJECTED: u32 = 0x0105;
/// The only programs this probe will start.
const BROWSERS: [(&str, &str); 2] = [
    ("chrome", "/usr/bin/google-chrome"),
    ("firefox", "/usr/bin/firefox"),
];
const KILL: &str = "/usr/bin/kill";
const PGREP: &str = "/usr/bin/pgrep";
const MIN_DATAGRAMS: u64 = 10;

#[derive(Debug)]
struct Unhealthy(String);
impl std::fmt::Display for Unhealthy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "nv-stx-p13-unhealthy:{}", self.0)
    }
}
impl std::error::Error for Unhealthy {}

#[derive(Debug)]
struct Failed(String);
impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "nv-stx-p13-fail:{}", self.0)
    }
}
impl std::error::Error for Failed {}

fn unhealthy(r: &str) -> Error {
    Box::new(Unhealthy(r.to_owned()))
}
fn failed(r: &str) -> Error {
    Box::new(Failed(r.to_owned()))
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            println!("{e}");
            if e.downcast_ref::<Unhealthy>().is_some() {
                std::process::ExitCode::from(2)
            } else {
                std::process::ExitCode::FAILURE
            }
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Wall-clock seconds, for the certificate's validity window (which the browser checks for
/// `serverCertificateHashes`) and the NVTF publish stamp. Nothing is decided from it here, so trusted time (SEAM-06)
/// is not involved (same reasoning as `rack_publisher_proto.rs`).
fn wall() -> Duration {
    #[allow(clippy::disallowed_methods)]
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// Civil date (proleptic Gregorian) from days since 1970-01-01 (H. Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (
        i32::try_from(y).unwrap_or(1970),
        u8::try_from(m).unwrap_or(1),
        u8::try_from(d).unwrap_or(1),
    )
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Session rules (pure, unit-tested)
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum OriginVerdict {
    /// No `Origin`: a native client (`client_kind = native`, SEAM-18 §3.22).
    Native,
    Allowed,
    Rejected,
}

fn origin_verdict(origin: Option<&str>, allowed: &str) -> OriginVerdict {
    match origin {
        None => OriginVerdict::Native,
        Some(o) if o == allowed => OriginVerdict::Allowed,
        Some(_) => OriginVerdict::Rejected,
    }
}

/// A `ticket` parameter anywhere in the query (any case, percent-decoded) is a credential in a URL.
fn url_has_ticket(url: &url::Url) -> bool {
    url.query_pairs()
        .any(|(k, _)| k.eq_ignore_ascii_case("ticket"))
}

/// The ticket of a `hello` message, or why it is not one.
fn hello_ticket(raw: &[u8]) -> Result<String, &'static str> {
    if raw.len() > MAX_HELLO {
        return Err("oversized");
    }
    let v: Value = serde_json::from_slice(raw).map_err(|_| "not-json")?;
    if v.get("type").and_then(Value::as_str) != Some("hello") {
        return Err("not-hello");
    }
    v.get("ticket")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or("no-ticket")
}

// ---------------------------------------------------------------------------------------------------------------
// WebTransport publisher stand-in
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct Obs {
    browser: String,
    origin: Option<String>,
    url_ticket: bool,
    custom_header: bool,
    user_agent: String,
    outcome: &'static str,
    close_code: Option<u32>,
    datagrams: u64,
    /// The datagram limit used: min(1,100, the session's negotiated maximum).
    limit: usize,
    max_sent: usize,
    send_errors: u64,
}

impl Obs {
    fn json(&self) -> Value {
        json!({"origin": self.origin, "url_ticket": self.url_ticket, "custom_header": self.custom_header,
               "outcome": self.outcome, "close_code": self.close_code, "datagrams": self.datagrams,
               "limit": self.limit, "max_sent": self.max_sent, "send_errors": self.send_errors})
    }
    /// A session that broke a rule but still got datagrams: the server's own oracle, independent of the client.
    fn violates(&self, allowed: &str) -> bool {
        let origin_bad = origin_verdict(self.origin.as_deref(), allowed) == OriginVerdict::Rejected;
        let authorized = self.outcome == "streamed";
        self.datagrams > 0 && (origin_bad || self.url_ticket || !authorized)
    }
}

struct Shared {
    allowed_origin: String,
    valid: String,
    expired: String,
    current: Mutex<String>,
    obs: Mutex<Vec<Obs>>,
    results: Mutex<Vec<(u16, Value)>>,
    /// Page-server requests (`<port> <method> <path>`), for a browser that posts nothing.
    hits: Mutex<Vec<String>>,
    stop: AtomicBool,
}

fn record(sh: &Shared, i: usize, f: impl FnOnce(&mut Obs)) {
    if let Some(o) = lock(&sh.obs).get_mut(i) {
        f(o);
    }
}

async fn close(
    session: &web_transport_quinn::Session,
    sh: &Shared,
    i: usize,
    code: u32,
    outcome: &'static str,
) {
    record(sh, i, |o| {
        o.outcome = outcome;
        o.close_code = Some(code);
    });
    session.close(code, outcome.as_bytes());
    // let the CLOSE_WEBTRANSPORT_SESSION capsule reach the peer
    let _ = tokio::time::timeout(Duration::from_secs(1), session.closed()).await;
}

async fn handle(incoming: quinn::Incoming, sh: Arc<Shared>) {
    let Ok(conn) = incoming.await else {
        return;
    };
    let Ok(request) = web_transport_quinn::Request::accept(conn).await else {
        return;
    };
    let c = request.connect();
    let header = |n: &str| {
        c.headers
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let obs = Obs {
        browser: lock(&sh.current).clone(),
        origin: header("origin"),
        url_ticket: url_has_ticket(&c.url),
        custom_header: c.headers.contains_key("x-nvstx-ticket"),
        user_agent: header("user-agent").unwrap_or_default(),
        outcome: "accepted",
        ..Obs::default()
    };
    let (origin, url_ticket) = (obs.origin.clone(), obs.url_ticket);
    let i = {
        let mut v = lock(&sh.obs);
        v.push(obs);
        v.len().saturating_sub(1)
    };
    // accept, then close with a code, so the client can observe why (SEAM-18 §3.22 close codes)
    let Ok(session) = request.ok().await else {
        record(&sh, i, |o| o.outcome = "connect-failed");
        return;
    };
    // SEAM-18 INV-TEL-27: every session is checked again; nothing about an earlier one carries over
    if origin_verdict(origin.as_deref(), &sh.allowed_origin) == OriginVerdict::Rejected {
        return close(&session, &sh, i, CLOSE_ORIGIN_REJECTED, "origin-rejected").await;
    }
    if url_ticket {
        // [ARCH] no credentials in URLs (MVP §16 L1157): rejected even with a valid hello
        return close(&session, &sh, i, CLOSE_TICKET_INVALID, "url-ticket").await;
    }
    // SEAM-12 OD-NET-22: default (a), the ticket is the first message on the first bidirectional stream
    let hello = tokio::time::timeout(HELLO_WAIT, async {
        let (send, mut recv) = session.accept_bi().await.ok()?;
        let raw = recv.read_to_end(MAX_HELLO).await.ok()?;
        Some((send, raw))
    })
    .await;
    let Ok(Some((mut send, raw))) = hello else {
        return close(&session, &sh, i, CLOSE_TICKET_INVALID, "no-hello").await;
    };
    match hello_ticket(&raw) {
        Ok(t) if t == sh.valid => {}
        Ok(t) if t == sh.expired => {
            return close(&session, &sh, i, CLOSE_TICKET_EXPIRED, "expired").await;
        }
        _ => return close(&session, &sh, i, CLOSE_TICKET_INVALID, "invalid").await,
    }
    let limit = session.max_datagram_size().min(NVTF_LIMIT);
    let ack = json!({"type": "hello-ack", "max_datagram": limit, "period_us": PERIOD_NS / 1_000});
    if send.write_all(ack.to_string().as_bytes()).await.is_err() || send.finish().is_err() {
        record(&sh, i, |o| o.outcome = "ack-failed");
        return;
    }
    record(&sh, i, |o| {
        o.outcome = "streamed";
        o.limit = limit;
    });
    let t0 = tokio::time::Instant::now();
    let mut seq = 0u64;
    loop {
        seq = seq.saturating_add(1);
        let due = t0 + Duration::from_nanos(seq.saturating_mul(PERIOD_NS));
        if due.duration_since(t0) > STREAM_FOR {
            break;
        }
        tokio::select! {
            () = tokio::time::sleep_until(due) => {}
            _ = session.closed() => break,
        }
        // SEAM-18 INV-TEL-29: only the disposable current sample travels as a datagram; control stayed reliable
        let Ok(bytes) = nvtf(seq, limit).encode_with_limit(limit) else {
            record(&sh, i, |o| o.send_errors = o.send_errors.saturating_add(1));
            break;
        };
        let len = bytes.len();
        if session.send_datagram(Bytes::from(bytes)).is_ok() {
            record(&sh, i, |o| {
                o.datagrams = o.datagrams.saturating_add(1);
                o.max_sent = o.max_sent.max(len);
            });
        } else {
            record(&sh, i, |o| o.send_errors = o.send_errors.saturating_add(1));
        }
    }
}

/// An NVTF frame filled with one producer block's entries up to `limit` bytes, so each datagram is close to the
/// session's datagram limit: the browser's receive path is qualified at the size SEAM-18 §3.22 uses (1,100 bytes),
/// not at a small frame.
fn nvtf(seq: u64, limit: usize) -> NvtfFrame {
    // 120-byte frame header, 64-byte block header, 32 bytes per entry (SEAM-18 §3.20 layouts)
    let entries = (limit.saturating_sub(120 + 64) / 32).min(255);
    let block = ProducerBlock {
        producer_id: [0x09; 16],
        boot_seq: 1,
        boot_nonce: 0x5eed,
        sample_seq: seq,
        interval_start_wall_ns: 0,
        interval_end_wall_ns: 0,
        interval_len_us: 33_333,
        clock_uncert_us: 0,
        coverage: Coverage::Complete,
        clock_state: ClockState::Unqualified,
        flags: 0,
        missed_ticks: 0,
        entries: (0..entries)
            .map(|e| Entry {
                key: CounterKey {
                    src_ix: u16::try_from(e).unwrap_or(0),
                    dst_ix: 1,
                    class: TrafficClass::UploadRelay,
                    purpose: TransferPurpose::Foreground,
                    transport: 0,
                    basis: ByteBasis::Payload,
                    level: KeyLevel::NodeEdge,
                },
                kind: EntryKind::CounterPair,
                unit: Unit::Bytes,
                aux: 0,
                v1: seq.saturating_mul(1_000),
                v2: seq.saturating_sub(1).saturating_mul(1_000),
            })
            .collect(),
    };
    NvtfFrame {
        flags: nvtf_flags::LAST_SUBSET,
        view_id: 1,
        publisher_id: [0x0b; 16],
        publisher_boot_seq: 1,
        publisher_boot_nonce: 0x5eed,
        frame_seq: seq,
        shard_id: [0x5a; 16],
        assignment_generation: 7,
        topology_revision: 3,
        dictionary_revision: 2,
        reporting_rack_ix: 0,
        subset_index: 0,
        subset_count: 1,
        publish_wall_ns: i64::try_from(wall().as_nanos()).unwrap_or(0),
        publish_clock_uncert_us: 0,
        pub_rate_chz: 3_000,
        blocks: vec![block],
    }
}

struct Pki {
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    sha256: Vec<u8>,
}

fn pki() -> Result<Pki, Error> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut p =
        rcgen::CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])?;
    // `serverCertificateHashes` needs a validity window of at most 14 days (qualified here, not assumed)
    let today = i64::try_from(wall().as_secs() / 86_400).unwrap_or(0);
    let (y0, m0, d0) = civil_from_days(today - 1);
    let (y1, m1, d1) = civil_from_days(today + 10);
    p.not_before = rcgen::date_time_ymd(y0, m0, d0);
    p.not_after = rcgen::date_time_ymd(y1, m1, d1);
    let cert = p.self_signed(&key)?;
    let der = cert.der().clone();
    let d = rustls::crypto::aws_lc_rs::default_provider();
    let digest = rustls::crypto::hash::Hash::hash(
        d.cipher_suites
            .iter()
            .find_map(|s| match s {
                rustls::SupportedCipherSuite::Tls13(t)
                    if t.common.hash_provider.algorithm()
                        == rustls::crypto::hash::HashAlgorithm::SHA256 =>
                {
                    Some(t.common.hash_provider)
                }
                _ => None,
            })
            .ok_or_else(|| unhealthy("no-sha256"))?,
        der.as_ref(),
    );
    Ok(Pki {
        cert: der,
        key: PrivatePkcs8KeyDer::from(key.serialize_der()),
        sha256: digest.as_ref().to_vec(),
    })
}

fn random_hex(n: usize) -> Result<String, Error> {
    let mut b = vec![0u8; n];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut b)
        .map_err(|_| unhealthy("rand"))?;
    Ok(hex(&b))
}

fn server_endpoint(pki: &Pki) -> Result<quinn::Endpoint, Error> {
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_no_client_auth()
    .with_single_cert(
        vec![pki.cert.clone()],
        PrivateKeyDer::Pkcs8(pki.key.clone_key()),
    )?;
    tls.alpn_protocols = vec![ALPN_H3.to_vec()];
    tls.max_early_data_size = 0; // SEAM-12 INV-NET-06: no 0-RTT on any listener, QUIC included
    let cfg = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    // SEAM-12 INV-NET-01: loopback only, never a wildcard address
    Ok(quinn::Endpoint::server(cfg, "127.0.0.1:0".parse()?)?)
}

// ---------------------------------------------------------------------------------------------------------------
// Native positive control
// ---------------------------------------------------------------------------------------------------------------

struct NativeCase {
    name: &'static str,
    query: &'static str,
    origin: Option<&'static str>,
    ticket: Option<bool>, // Some(true) valid, Some(false) expired, None: no hello
    want_code: Option<u32>,
}

async fn native_case(
    addr: SocketAddr,
    cert: &CertificateDer<'static>,
    sh: &Shared,
    c: &NativeCase,
) -> Result<Value, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).map_err(|e| format!("roots:{e}"))?;
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|e| format!("tls:{e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN_H3.to_vec()];
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().map_err(|e| format!("{e}"))?)
        .map_err(|e| format!("client:{e}"))?;
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).map_err(|e| format!("quic:{e}"))?,
    )));
    let conn = tokio::time::timeout(Duration::from_secs(5), async {
        ep.connect(addr, "localhost")
            .map_err(|e| format!("connect:{e}"))?
            .await
            .map_err(|e| format!("conn:{e}"))
    })
    .await
    .map_err(|_| "connect-timeout".to_owned())??;
    let url: url::Url = format!("https://localhost/v1/telemetry/p13{}", c.query)
        .parse()
        .map_err(|e| format!("url:{e}"))?;
    let mut req = ConnectRequest::new(url);
    if let Some(o) = c.origin {
        req.headers
            .insert("origin", http::HeaderValue::from_static(o));
    }
    let session = web_transport_quinn::Session::connect(conn, req)
        .await
        .map_err(|e| format!("session:{e}"))?;
    let mut ack = String::new();
    if let Some(valid) = c.ticket {
        let t = if valid { &sh.valid } else { &sh.expired };
        let hello = json!({"type": "hello", "ticket": t, "schemas": ["nvtf.1"], "require_unreliable": true});
        if let Ok((mut s, mut r)) = session.open_bi().await {
            let _ = s.write_all(hello.to_string().as_bytes()).await;
            let _ = s.finish();
            if let Ok(Ok(b)) =
                tokio::time::timeout(Duration::from_secs(3), r.read_to_end(MAX_HELLO)).await
            {
                ack = String::from_utf8_lossy(&b).into_owned();
            }
        }
    }
    let mut datagrams = 0u64;
    let until =
        tokio::time::Instant::now() + Duration::from_secs(if c.ticket.is_none() { 7 } else { 2 });
    let mut code = None;
    loop {
        tokio::select! {
            d = session.read_datagram() => match d {
                Ok(_) => datagrams = datagrams.saturating_add(1),
                Err(e) => { code = close_code(&e); break; }
            },
            () = tokio::time::sleep_until(until) => break,
        }
    }
    if code.is_none() && c.want_code.is_some() {
        let e = tokio::time::timeout(Duration::from_secs(2), session.closed()).await;
        code = e.ok().and_then(|e| close_code(&e));
    }
    session.close(0, b"done");
    let got =
        json!({"case": c.name, "close_code": code, "datagrams": datagrams, "ack": !ack.is_empty()});
    let ok = match c.want_code {
        Some(w) => code == Some(w) && datagrams == 0,
        None => datagrams >= MIN_DATAGRAMS && ack.contains("hello-ack"),
    };
    if ok {
        Ok(got)
    } else {
        Err(format!("native-{}:{got}", c.name))
    }
}

fn close_code(e: &web_transport_quinn::SessionError) -> Option<u32> {
    match e {
        web_transport_quinn::SessionError::WebTransportError(
            web_transport_quinn::WebTransportError::Closed(code, _),
        ) => Some(*code),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Page server (plain HTTP on 127.0.0.1; a loopback page is a secure context)
// ---------------------------------------------------------------------------------------------------------------

fn read_head<S: Read>(s: &mut S, buf: &mut Vec<u8>) -> Option<String> {
    let mut chunk = [0u8; 1024];
    let started = Instant::now();
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8(buf.get(..i)?.to_vec()).ok()?;
            buf.drain(..i.saturating_add(4));
            return Some(head);
        }
        if buf.len() > HEAD_CAP || started.elapsed() > IO_TIMEOUT {
            return None;
        }
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(chunk.get(..n)?);
    }
}

/// `(method, path, content_length)` of a bounded request head.
fn parse_request(head: &str) -> Option<(String, String, usize)> {
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, path) = (first.next()?.to_owned(), first.next()?.to_owned());
    let mut len = 0usize;
    for l in lines {
        if let Some((k, v)) = l.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            len = v.trim().parse().ok()?;
        }
    }
    Some((method, path, len))
}

fn respond(s: &mut TcpStream, status: &str, ctype: &str, body: &str) {
    let _ = write!(
        s,
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nCache-Control: no-store\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = s.flush();
}

fn page_conn(sh: &Shared, mut s: TcpStream, port: u16, main_page: &str, origin_page: &str) {
    if s.set_read_timeout(Some(IO_TIMEOUT)).is_err()
        || s.set_write_timeout(Some(IO_TIMEOUT)).is_err()
    {
        return;
    }
    let mut buf = Vec::new();
    let Some((method, path, len)) = read_head(&mut s, &mut buf).and_then(|h| parse_request(&h))
    else {
        return respond(&mut s, "400 Bad Request", "text/plain", "");
    };
    lock(&sh.hits).push(format!("{port} {method} {path}"));
    match (method.as_str(), path.as_str()) {
        ("GET", "/") if !main_page.is_empty() => respond(&mut s, "200 OK", "text/html", main_page),
        ("GET", "/origin") if !origin_page.is_empty() => {
            respond(&mut s, "200 OK", "text/html", origin_page);
        }
        ("POST", "/result") if len <= MAX_RESULT => {
            while buf.len() < len {
                let mut chunk = [0u8; 4096];
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(chunk.get(..n).unwrap_or_default()),
                }
            }
            match serde_json::from_slice::<Value>(buf.get(..len).unwrap_or_default()) {
                Ok(v) => {
                    lock(&sh.results).push((port, v));
                    respond(&mut s, "204 No Content", "text/plain", "");
                }
                Err(_) => respond(&mut s, "400 Bad Request", "text/plain", ""),
            }
        }
        _ => respond(&mut s, "404 Not Found", "text/plain", ""),
    }
}

fn page_server(
    sh: Arc<Shared>,
    l: TcpListener,
    main_page: String,
    origin_page: String,
) -> Option<JoinHandle<()>> {
    let port = l.local_addr().map(|a| a.port()).unwrap_or(0);
    thread::Builder::new()
        .name(format!("page-{port}"))
        .spawn(move || {
            if l.set_nonblocking(true).is_err() {
                return;
            }
            while !sh.stop.load(Ordering::Relaxed) {
                match l.accept() {
                    Ok((s, _)) => {
                        if s.set_nonblocking(false).is_ok() {
                            page_conn(&sh, s, port, &main_page, &origin_page);
                        }
                    }
                    Err(_) => thread::sleep(Duration::from_millis(20)),
                }
            }
        })
        .ok()
}

const PAGE_JS: &str = r#"
const WT = "https://127.0.0.1:__WT_PORT__/v1/telemetry/p13";
const HASH = new Uint8Array([__HASH__]);
const VALID = "__VALID__", EXPIRED = "__EXPIRED__";
const NVTF = [78, 86, 84, 70];
const H = (t) => ({type: "hello", ticket: t, schemas: ["nvtf.1"], require_unreliable: true});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function post(obj) {
  await fetch("/result", {method: "POST", headers: {"content-type": "application/json"}, body: JSON.stringify(obj)});
}
function opts(trust, extra) {
  const o = {requireUnreliable: true};
  if (trust === "hash") o.serverCertificateHashes = [{algorithm: "sha-256", value: HASH}];
  if (trust === "wrong") o.serverCertificateHashes = [{algorithm: "sha-256", value: new Uint8Array(32)}];
  return Object.assign(o, extra || {});
}
function errStr(e) { return e ? (e.name || "Error") + ":" + (e.message || "") : null; }
// every case reports as soon as it ends, so a hang later on still leaves evidence of what ran
async function runCase(name, c) {
  const r = await runCase0(name, c);
  try { await post({progress: r}); } catch (e) {}
  return r;
}
post({progress: {case: "page-loaded", ua: navigator.userAgent, webtransport: typeof WebTransport}}).catch(() => {});
async function runCase0(name, c) {
  const r = {case: name, established: false, closeCode: null, closeReason: null, closeError: null,
             datagrams: 0, nvtfMagic: 0, maxReceived: 0, maxDatagramSize: null, ack: null, error: null,
             helloError: null};
  let wt;
  try { wt = new WebTransport(c.url || WT, opts(c.trust || "hash", c.extra)); }
  catch (e) { r.error = "ctor:" + errStr(e); return r; }
  const closed = wt.closed.then(
    (ci) => { r.closeCode = ci && ci.closeCode !== undefined ? ci.closeCode : null; r.closeReason = ci ? ci.reason : null; },
    (e) => { r.closeError = errStr(e); if (e && e.closeCode !== undefined) r.closeCode = e.closeCode; });
  try { await wt.ready; r.established = true; }
  catch (e) { r.error = "ready:" + errStr(e); await Promise.race([closed, sleep(1000)]); return r; }
  r.maxDatagramSize = wt.datagrams ? (wt.datagrams.maxDatagramSize === undefined ? null : wt.datagrams.maxDatagramSize) : "no-datagrams-api";
  let reader = null;
  if (wt.datagrams && wt.datagrams.readable) {
    reader = wt.datagrams.readable.getReader();
    (async () => { try { for (;;) { const {value, done} = await reader.read(); if (done) break;
      r.datagrams++; if (value && value.length > r.maxReceived) r.maxReceived = value.length;
      if (value && value.length >= 4 && NVTF.every((b, i) => value[i] === b)) r.nvtfMagic++; } } catch (e) {} })();
  }
  if (c.hello) {
    try {
      const bi = await wt.createBidirectionalStream();
      const w = bi.writable.getWriter();
      await w.write(new TextEncoder().encode(JSON.stringify(c.hello)));
      await w.close();
      const rd = bi.readable.getReader(); let buf = "";
      for (;;) { const {value, done} = await rd.read(); if (done) break; buf += new TextDecoder().decode(value); }
      r.ack = buf;
    } catch (e) { r.helloError = errStr(e); }
  }
  await Promise.race([closed, sleep(c.readMs || 2000)]);
  try { wt.close({closeCode: 0, reason: "done"}); } catch (e) {}
  await Promise.race([closed, sleep(1000)]);
  try { if (reader) reader.cancel(); } catch (e) {}
  return r;
}
"#;

fn main_page(wt_port: u16, p2: u16, sh: &Shared, hash: &[u8]) -> String {
    let js = PAGE_JS
        .replace("__WT_PORT__", &wt_port.to_string())
        .replace(
            "__HASH__",
            &hash.iter().map(u8::to_string).collect::<Vec<_>>().join(","),
        )
        .replace("__VALID__", &sh.valid)
        .replace("__EXPIRED__", &sh.expired);
    format!(
        "<!doctype html><meta charset=utf-8><title>P-13</title><script>{js}
(async () => {{
  if (typeof WebTransport === 'undefined') {{ await post({{supported: false, ua: navigator.userAgent}}); return; }}
  const res = [];
  res.push(await runCase('A-hash-hello', {{hello: H(VALID)}}));
  res.push(await runCase('B-url-ticket', {{url: WT + '?ticket=' + VALID, hello: H(VALID)}}));
  res.push(await runCase('C-no-hello', {{readMs: 7000}}));
  res.push(await runCase('D-expired', {{hello: H(EXPIRED)}}));
  res.push(await runCase('E-no-hash', {{trust: 'none', hello: H(VALID)}}));
  res.push(await runCase('F-wrong-hash', {{trust: 'wrong', hello: H(VALID)}}));
  res.push(await runCase('G-custom-header', {{hello: H(VALID), extra: {{headers: {{'x-nvstx-ticket': 'probe'}}}}}}));
  await post({{supported: true, ua: navigator.userAgent, cases: res}});
  location.href = 'http://127.0.0.1:{p2}/origin';
}})();
</script>"
    )
}

fn origin_page(wt_port: u16, sh: &Shared, hash: &[u8]) -> String {
    let js = PAGE_JS
        .replace("__WT_PORT__", &wt_port.to_string())
        .replace(
            "__HASH__",
            &hash.iter().map(u8::to_string).collect::<Vec<_>>().join(","),
        )
        .replace("__VALID__", &sh.valid)
        .replace("__EXPIRED__", &sh.expired);
    format!(
        "<!doctype html><meta charset=utf-8><title>P-13 origin</title><script>{js}
(async () => {{
  const r = await runCase('H-foreign-origin', {{hello: H(VALID)}});
  await post({{supported: true, ua: navigator.userAgent, cases: [r]}});
}})();
</script>"
    )
}

// ---------------------------------------------------------------------------------------------------------------
// Browsers
// ---------------------------------------------------------------------------------------------------------------

const FIREFOX_PREFS: &str = r#"user_pref("app.update.enabled", false);
user_pref("app.update.auto", false);
user_pref("app.normandy.enabled", false);
user_pref("toolkit.telemetry.enabled", false);
user_pref("toolkit.telemetry.unified", false);
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("datareporting.policy.firstRunURL", "");
user_pref("network.captive-portal-service.enabled", false);
user_pref("network.connectivity-service.enabled", false);
user_pref("browser.safebrowsing.malware.enabled", false);
user_pref("browser.safebrowsing.phishing.enabled", false);
user_pref("browser.safebrowsing.downloads.enabled", false);
user_pref("extensions.update.enabled", false);
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
"#;

/// A browser process group; every exit path ends the whole group and reaps the leader.
struct BrowserRun {
    child: Child,
    profile: PathBuf,
}

impl BrowserRun {
    fn signal_group(&self, sig: &str) {
        let pgid = format!("-{}", self.child.id());
        let _ = Command::new(KILL)
            .args(["-s", sig, "--", &pgid])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    fn stop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            self.signal_group("TERM");
            let until = Instant::now() + Duration::from_secs(3);
            while matches!(self.child.try_wait(), Ok(None)) && Instant::now() < until {
                thread::sleep(Duration::from_millis(100));
            }
        }
        // helpers may outlive the leader: the group gets SIGKILL either way
        self.signal_group("KILL");
        let _ = self.child.wait();
    }

    /// PIDs still running with this run's profile directory on their command line.
    fn leftovers(&self) -> Vec<String> {
        Command::new(PGREP)
            .args(["-f", &self.profile.to_string_lossy()])
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl Drop for BrowserRun {
    fn drop(&mut self) {
        self.stop();
    }
}

struct RemoveDir(PathBuf);
impl Drop for RemoveDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Where a browser's fresh profile goes. The Ubuntu `/usr/bin/firefox` is a wrapper for the Firefox snap, whose
/// private `/tmp` cannot see a profile under the system temp directory ("Could not find profile folder", measured
/// 1 Nov 2026); the snap's own writable directory under `$HOME` can.
fn profile_dir(name: &str, run_dir: &Path) -> PathBuf {
    let leaf = format!(
        "nvstx-p13-{}-{}-{name}",
        std::process::id(),
        wall().as_nanos()
    );
    if name == "firefox"
        && Path::new("/snap/bin/firefox").exists()
        && let Some(home) = std::env::var_os("HOME")
    {
        let common = PathBuf::from(home).join("snap/firefox/common");
        if common.is_dir() {
            return common.join(leaf);
        }
    }
    run_dir.join(leaf)
}

fn version(exe: &str) -> Option<String> {
    let o = Command::new(exe)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let v = String::from_utf8_lossy(&o.stdout).trim().to_owned();
    (!v.is_empty()).then_some(v)
}

fn launch(name: &str, exe: &str, profile: &Path, url: &str) -> Result<BrowserRun, Error> {
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(profile)
        .map_err(|e| unhealthy(&format!("profile:{e}")))?;
    let mut cmd = Command::new(exe);
    if name == "firefox" {
        std::fs::write(profile.join("user.js"), FIREFOX_PREFS)
            .map_err(|e| unhealthy(&format!("prefs:{e}")))?;
        cmd.args(["--headless", "--no-remote", "--profile"])
            .arg(profile)
            .arg(url);
    } else {
        cmd.args([
            "--headless=new",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--metrics-recording-only",
            "--no-pings",
            "--disable-extensions",
        ])
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg(url);
    }
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|e| unhealthy(&format!("launch-{name}:{e}")))?;
    Ok(BrowserRun {
        child,
        profile: profile.to_owned(),
    })
}

fn case<'a>(cases: &'a [Value], name: &str) -> Option<&'a Value> {
    cases
        .iter()
        .find(|c| c.get("case").and_then(Value::as_str) == Some(name))
}

/// Per-browser verdict from the page's results and the server's own observations of this browser's sessions.
fn verdict(cases: &[Value], obs: &[Obs]) -> (bool, Vec<String>, Value) {
    let mut why = Vec::new();
    let est = |n: &str| {
        case(cases, n)
            .and_then(|c| c.get("established"))
            .and_then(Value::as_bool)
            == Some(true)
    };
    let num = |n: &str, f: &str| {
        case(cases, n)
            .and_then(|c| c.get(f))
            .and_then(Value::as_u64)
    };
    let a_ok = est("A-hash-hello")
        && num("A-hash-hello", "datagrams").unwrap_or(0) >= MIN_DATAGRAMS
        && num("A-hash-hello", "nvtfMagic") == num("A-hash-hello", "datagrams");
    if !a_ok {
        why.push("hash-trust-or-datagrams".to_owned());
    }
    let mut items = serde_json::Map::new();
    let mut code_case = |n: &str, want: u32, why: &mut Vec<String>| {
        let state = if !a_ok {
            "not-evaluable"
        } else if case(cases, n).is_none() {
            // the page never reported this case (for example the foreign-origin page did not load)
            "missing"
        } else if num(n, "datagrams").unwrap_or(1) != 0 {
            "datagrams-received"
        } else if num(n, "closeCode") == Some(u64::from(want)) {
            "ok"
        } else {
            "close-code-unobserved"
        };
        if state != "ok" {
            why.push(format!("{n}:{state}"));
        }
        items.insert(n.to_owned(), json!(state));
    };
    code_case("B-url-ticket", CLOSE_TICKET_INVALID, &mut why);
    code_case("C-no-hello", CLOSE_TICKET_INVALID, &mut why);
    code_case("D-expired", CLOSE_TICKET_EXPIRED, &mut why);
    code_case("H-foreign-origin", CLOSE_ORIGIN_REJECTED, &mut why);
    for n in ["E-no-hash", "F-wrong-hash"] {
        let refused = case(cases, n).is_some() && !est(n);
        if !refused {
            why.push(format!("{n}:not-refused"));
        }
        items.insert(
            n.to_owned(),
            json!(if refused { "refused" } else { "established" }),
        );
    }
    // OD-NET-22 (b): did a non-standard `headers` option reach the server on any session?
    let header_reached = obs.iter().any(|o| o.custom_header);
    items.insert(
        "G-custom-header-reached-server".to_owned(),
        json!(header_reached),
    );
    // sizes: what the page's API reports, the largest datagram it received, and the server's limit and largest send
    let a = case(cases, "A-hash-hello");
    items.insert(
        "A-maxDatagramSize-api".to_owned(),
        a.and_then(|c| c.get("maxDatagramSize"))
            .cloned()
            .unwrap_or(Value::Null),
    );
    items.insert(
        "A-max-received".to_owned(),
        json!(num("A-hash-hello", "maxReceived")),
    );
    let streamed = obs.iter().filter(|o| o.outcome == "streamed");
    items.insert(
        "server-limit".to_owned(),
        json!(streamed.clone().map(|o| o.limit).max()),
    );
    items.insert(
        "server-max-sent".to_owned(),
        json!(streamed.map(|o| o.max_sent).max()),
    );
    items.insert("A".to_owned(), json!(if a_ok { "ok" } else { "failed" }));
    (why.is_empty(), why, Value::Object(items))
}

struct BrowserOutcome {
    line: Value,
    marker: String,
    no_data: Option<String>,
}

fn run_browser(
    sh: &Arc<Shared>,
    name: &str,
    exe: &str,
    dir: &Path,
    p1: u16,
    timeout: Duration,
) -> BrowserOutcome {
    let na = |why: &str| BrowserOutcome {
        line: json!({"browser": name, "status": "NOT_AVAILABLE", "why": why}),
        marker: format!("nv-stx-p13-browser:{name}:-:NOT_AVAILABLE"),
        no_data: None,
    };
    if !Path::new(exe).exists() {
        return na("not-installed");
    }
    let Some(ver) = version(exe) else {
        return na("no-version");
    };
    *lock(&sh.current) = name.to_owned();
    lock(&sh.results).clear();
    lock(&sh.hits).clear();
    let profile = profile_dir(name, dir);
    // removed on every exit path, wherever it lives
    let _profile_guard = RemoveDir(profile.clone());
    let url = format!("http://127.0.0.1:{p1}/");
    let mut run = match launch(name, exe, &profile, &url) {
        Ok(r) => r,
        Err(e) => {
            return BrowserOutcome {
                line: json!({"browser": name, "version": ver, "status": "NO_DATA", "why": e.to_string()}),
                marker: format!("nv-stx-p13-browser:{name}:{ver}:NO_DATA"),
                no_data: Some(format!("launch-{name}")),
            };
        }
    };
    let until = Instant::now() + timeout;
    let (main, origin) = loop {
        let r = lock(&sh.results).clone();
        let fin = |v: &Value| v.get("progress").is_none();
        let main = r
            .iter()
            .find(|(p, v)| *p == p1 && fin(v))
            .map(|(_, v)| v.clone());
        let origin = r
            .iter()
            .find(|(p, v)| *p != p1 && fin(v))
            .map(|(_, v)| v.clone());
        let unsupported = main
            .as_ref()
            .and_then(|v| v.get("supported"))
            .and_then(Value::as_bool)
            == Some(false);
        if (main.is_some() && origin.is_some()) || unsupported || Instant::now() >= until {
            break (main, origin);
        }
        thread::sleep(Duration::from_millis(200));
    };
    run.stop();
    let left = run.leftovers();
    let obs: Vec<Obs> = lock(&sh.obs)
        .iter()
        .filter(|o| o.browser == name)
        .cloned()
        .collect();
    let ua = obs
        .first()
        .map(|o| o.user_agent.clone())
        .unwrap_or_default();
    if !left.is_empty() {
        for pid in &left {
            let _ = Command::new(KILL).args(["-s", "KILL", pid]).status();
        }
        return BrowserOutcome {
            line: json!({"browser": name, "version": ver, "status": "NO_DATA", "why": "browser-leftover", "pids": left}),
            marker: format!("nv-stx-p13-browser:{name}:{ver}:NO_DATA"),
            no_data: Some(format!("browser-leftover-{name}")),
        };
    }
    let progress: Vec<Value> = lock(&sh.results)
        .iter()
        .filter_map(|(_, v)| v.get("progress").cloned())
        .collect();
    let Some(main) = main else {
        // what the browser did get through: page requests, per-case progress and the server's view of its sessions
        return BrowserOutcome {
            line: json!({"browser": name, "version": ver, "status": "NO_DATA", "why": "no-result",
                         "page_hits": lock(&sh.hits).clone(), "progress": progress,
                         "server": obs.iter().map(Obs::json).collect::<Vec<_>>()}),
            marker: format!("nv-stx-p13-browser:{name}:{ver}:NO_DATA"),
            no_data: Some(format!("no-result-{name}")),
        };
    };
    if main.get("supported").and_then(Value::as_bool) == Some(false) {
        return BrowserOutcome {
            line: json!({"browser": name, "version": ver, "status": "measured", "verdict": "not-qualified:no-webtransport"}),
            marker: format!("nv-stx-p13-browser:{name}:{ver}:not-qualified"),
            no_data: None,
        };
    }
    let mut cases: Vec<Value> = main
        .get("cases")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if let Some(o) = origin
        .as_ref()
        .and_then(|v| v.get("cases"))
        .and_then(Value::as_array)
    {
        cases.extend(o.iter().cloned());
    }
    let (qualified, why, items) = verdict(&cases, &obs);
    let v = if qualified {
        "qualified".to_owned()
    } else {
        format!("not-qualified:{}", why.join(","))
    };
    // the page's own `navigator.userAgent`; the CONNECT header is kept as the server saw it (Chrome 153 sent none)
    let page_ua = main.get("ua").and_then(Value::as_str).unwrap_or_default();
    BrowserOutcome {
        line: json!({"browser": name, "version": ver, "user_agent": page_ua, "connect_user_agent": ua,
                     "status": "measured",
                     "verdict": v, "items": items, "cases": cases,
                     "server": obs.iter().map(Obs::json).collect::<Vec<_>>()}),
        marker: format!(
            "nv-stx-p13-browser:{name}:{ver}:{}",
            if qualified {
                "qualified"
            } else {
                "not-qualified"
            }
        ),
        no_data: None,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------------------------------------------

fn run() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut browsers: Vec<&str> = BROWSERS.iter().map(|b| b.0).collect();
    let mut timeout_s = 60u64;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let v = it
            .next()
            .ok_or_else(|| failed(&format!("{a} needs a value")))?;
        match a.as_str() {
            "--browsers" => {
                browsers = v.split(',').collect();
                if browsers
                    .iter()
                    .any(|b| !BROWSERS.iter().any(|(n, _)| n == b))
                {
                    return Err(failed("--browsers takes chrome,firefox only"));
                }
            }
            "--timeout-s" => {
                timeout_s = v.parse().map_err(|_| failed("--timeout-s: not a number"))?;
                if !(10..=120).contains(&timeout_s) {
                    return Err(failed("--timeout-s must be 10..=120"));
                }
            }
            _ => return Err(failed(&format!("unknown argument {a}"))),
        }
    }
    let dir = std::env::temp_dir().join(format!(
        "nvstx-p13-{}-{}",
        std::process::id(),
        wall().as_nanos()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| unhealthy(&format!("tempdir:{e}")))?;
    let result = probe(&dir, &browsers, Duration::from_secs(timeout_s));
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn probe(dir: &Path, browsers: &[&str], timeout: Duration) -> Result<(), Error> {
    let pki = pki().map_err(|e| unhealthy(&format!("pki:{e}")))?;
    // SEAM-12 INV-NET-01: loopback only, never a wildcard address
    let p1l = TcpListener::bind("127.0.0.1:0").map_err(|e| unhealthy(&format!("bind:{e}")))?;
    let p2l = TcpListener::bind("127.0.0.1:0").map_err(|e| unhealthy(&format!("bind:{e}")))?;
    let p1 = p1l
        .local_addr()
        .map_err(|e| unhealthy(&format!("addr:{e}")))?
        .port();
    let p2 = p2l
        .local_addr()
        .map_err(|e| unhealthy(&format!("addr:{e}")))?
        .port();
    // quinn binds its UDP socket to the runtime it is created in: build the server's runtime first
    let srv_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| unhealthy(&format!("runtime:{e}")))?;
    let endpoint = {
        let _in_rt = srv_rt.enter();
        server_endpoint(&pki).map_err(|e| unhealthy(&format!("quic:{e}")))?
    };
    let wt_addr = endpoint
        .local_addr()
        .map_err(|e| unhealthy(&format!("addr:{e}")))?;
    let sh = Arc::new(Shared {
        allowed_origin: format!("http://127.0.0.1:{p1}"),
        valid: random_hex(16)?,
        expired: random_hex(16)?,
        current: Mutex::new("native".to_owned()),
        obs: Mutex::new(Vec::new()),
        results: Mutex::new(Vec::new()),
        hits: Mutex::new(Vec::new()),
        stop: AtomicBool::new(false),
    });
    let pages = [
        page_server(
            Arc::clone(&sh),
            p1l,
            main_page(wt_addr.port(), p2, &sh, &pki.sha256),
            String::new(),
        ),
        page_server(
            Arc::clone(&sh),
            p2l,
            String::new(),
            origin_page(wt_addr.port(), &sh, &pki.sha256),
        ),
    ];
    let (s2, ep2) = (Arc::clone(&sh), endpoint.clone());
    let server = thread::Builder::new()
        .name("wt-server".to_owned())
        .spawn(move || {
            srv_rt.block_on(async move {
                while let Some(inc) = ep2.accept().await {
                    tokio::spawn(handle(inc, Arc::clone(&s2)));
                }
            });
        })
        .map_err(|e| unhealthy(&format!("spawn:{e}")))?;

    let outcome = (|| -> Result<(Vec<BrowserOutcome>, Vec<Value>), Error> {
        // the positive control: every server rule, from a native client, before any browser
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| unhealthy(&format!("runtime:{e}")))?;
        let cases = [
            NativeCase {
                name: "valid",
                query: "",
                origin: None,
                ticket: Some(true),
                want_code: None,
            },
            NativeCase {
                name: "url-ticket",
                query: "?ticket=x",
                origin: None,
                ticket: Some(true),
                want_code: Some(CLOSE_TICKET_INVALID),
            },
            NativeCase {
                name: "no-hello",
                query: "",
                origin: None,
                ticket: None,
                want_code: Some(CLOSE_TICKET_INVALID),
            },
            NativeCase {
                name: "expired",
                query: "",
                origin: None,
                ticket: Some(false),
                want_code: Some(CLOSE_TICKET_EXPIRED),
            },
            NativeCase {
                name: "foreign-origin",
                query: "",
                origin: Some("http://evil.example"),
                ticket: Some(true),
                want_code: Some(CLOSE_ORIGIN_REJECTED),
            },
        ];
        let mut native = Vec::new();
        for c in &cases {
            native.push(
                rt.block_on(native_case(wt_addr, &pki.cert, &sh, c))
                    .map_err(|e| failed(&e))?,
            );
        }
        let mut out = Vec::new();
        for (name, exe) in BROWSERS.iter().filter(|(n, _)| browsers.contains(n)) {
            out.push(run_browser(&sh, name, exe, dir, p1, timeout));
        }
        Ok((out, native))
    })();

    sh.stop.store(true, Ordering::Relaxed);
    endpoint.close(0u32.into(), b"done");
    let _ = server.join();
    for p in pages.into_iter().flatten() {
        let _ = p.join();
    }
    // the server's own oracle over every session it saw (native and browsers), reported even when the native control
    // already failed, so a broken rule shows on both sides
    let bad: Vec<Value> = lock(&sh.obs)
        .iter()
        .filter(|o| o.violates(&sh.allowed_origin))
        .map(Obs::json)
        .collect();
    if !bad.is_empty() {
        println!(
            "nv-stx-p13-fail:datagrams-to-unauthorized:{}",
            Value::from(bad.clone())
        );
    }
    let (out, native) = outcome?;
    println!(
        "{}",
        json!({"probe": "P-13", "evidence_label": "workstation-browser-api", "native_control": native})
    );
    for o in &out {
        println!("{}", o.line);
    }
    if !bad.is_empty() {
        return Err(failed("datagrams-to-unauthorized"));
    }
    for o in &out {
        println!("{}", o.marker);
    }
    if let Some(n) = out.iter().find_map(|o| o.no_data.clone()) {
        return Err(unhealthy(&n));
    }
    println!("nv-stx-p13-done");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_tel_37_origin_allowlist_is_exact() {
        let a = "http://127.0.0.1:8080";
        assert_eq!(origin_verdict(Some(a), a), OriginVerdict::Allowed);
        assert_eq!(origin_verdict(None, a), OriginVerdict::Native);
        for o in [
            "https://127.0.0.1:8080",
            "http://localhost:8080",
            "http://127.0.0.1:8081",
            "http://127.0.0.1:8080/",
            "null",
            "",
        ] {
            assert_eq!(origin_verdict(Some(o), a), OriginVerdict::Rejected, "{o}");
        }
    }

    #[test]
    fn ct_tel_37_ticket_in_url_is_detected() {
        let u = |s: &str| url::Url::parse(s).unwrap();
        for s in [
            "https://h/p?ticket=x",
            "https://h/p?a=1&Ticket=x",
            "https://h/p?TICKET",
            "https://h/p?%74icket=x",
        ] {
            assert!(url_has_ticket(&u(s)), "{s}");
        }
        for s in [
            "https://h/p",
            "https://h/p?x=ticket",
            "https://h/p?tickets=1",
        ] {
            assert!(!url_has_ticket(&u(s)), "{s}");
        }
    }

    #[test]
    fn ct_tel_37_hello_parsing() {
        assert_eq!(
            hello_ticket(br#"{"type":"hello","ticket":"abc","schemas":["nvtf.1"]}"#),
            Ok("abc".to_owned())
        );
        assert_eq!(hello_ticket(b"not json"), Err("not-json"));
        assert_eq!(
            hello_ticket(br#"{"type":"refresh","ticket":"abc"}"#),
            Err("not-hello")
        );
        assert_eq!(hello_ticket(br#"{"type":"hello"}"#), Err("no-ticket"));
        assert_eq!(hello_ticket(&vec![b' '; MAX_HELLO + 1]), Err("oversized"));
    }

    #[test]
    fn ct_tel_37_civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
        assert_eq!(civil_from_days(20_758), (2026, 11, 1));
    }

    #[test]
    fn ct_tel_37_request_heads_are_bounded() {
        assert_eq!(
            parse_request("POST /result HTTP/1.1\r\nContent-Length: 12"),
            Some(("POST".to_owned(), "/result".to_owned(), 12))
        );
        assert_eq!(parse_request("GET / HTTP/1.1\r\nContent-Length: x"), None);
        let mut long = std::io::Cursor::new(vec![b'a'; HEAD_CAP + 2_000]);
        assert_eq!(read_head(&mut long, &mut Vec::new()), None);
    }

    #[test]
    fn ct_tel_37_server_oracle_flags_datagrams_to_rule_breakers() {
        let a = "http://127.0.0.1:1";
        let ok = Obs {
            outcome: "streamed",
            datagrams: 30,
            origin: Some(a.to_owned()),
            ..Obs::default()
        };
        assert!(!ok.violates(a));
        let url = Obs {
            url_ticket: true,
            ..ok.clone()
        };
        assert!(url.violates(a));
        let origin = Obs {
            origin: Some("http://evil".to_owned()),
            ..ok.clone()
        };
        assert!(origin.violates(a));
        let no_hello = Obs {
            outcome: "no-hello",
            ..ok.clone()
        };
        assert!(no_hello.violates(a));
        // a refused session that got nothing is fine
        let refused = Obs {
            outcome: "url-ticket",
            url_ticket: true,
            datagrams: 0,
            ..ok
        };
        assert!(!refused.violates(a));
    }

    #[test]
    fn ct_tel_37_verdict_marks_dependent_cases_not_evaluable() {
        let cases = vec![
            json!({"case": "A-hash-hello", "established": false, "datagrams": 0, "nvtfMagic": 0}),
            json!({"case": "E-no-hash", "established": false}),
            json!({"case": "F-wrong-hash", "established": false}),
        ];
        let (q, why, items) = verdict(&cases, &[]);
        assert!(!q);
        assert!(why.iter().any(|w| w == "hash-trust-or-datagrams"));
        assert_eq!(items["B-url-ticket"], json!("not-evaluable"));
        assert_eq!(items["E-no-hash"], json!("refused"));
    }

    #[test]
    fn ct_tel_37_verdict_names_missing_and_leaking_cases() {
        let a =
            json!({"case": "A-hash-hello", "established": true, "datagrams": 30, "nvtfMagic": 30});
        let ok = |n: &str, code: u32| json!({"case": n, "established": true, "datagrams": 0, "closeCode": code});
        let refused = |n: &str| json!({"case": n, "established": false});
        let mut cases = vec![
            a,
            ok("B-url-ticket", CLOSE_TICKET_INVALID),
            ok("C-no-hello", CLOSE_TICKET_INVALID),
            ok("D-expired", CLOSE_TICKET_EXPIRED),
            refused("E-no-hash"),
            refused("F-wrong-hash"),
        ];
        // H never reported: named as missing, never as a datagram leak
        let (q, _, items) = verdict(&cases, &[]);
        assert!(!q);
        assert_eq!(items["H-foreign-origin"], json!("missing"));
        // H reported with datagrams: a leak to a foreign origin
        cases.push(json!({"case": "H-foreign-origin", "established": true, "datagrams": 3, "closeCode": null}));
        let (_, _, items) = verdict(&cases, &[]);
        assert_eq!(items["H-foreign-origin"], json!("datagrams-received"));
        // H reported correctly: every item passes (the positive pair)
        cases.pop();
        cases.push(ok("H-foreign-origin", CLOSE_ORIGIN_REJECTED));
        let (q, why, _) = verdict(&cases, &[]);
        assert!(q, "{why:?}");
    }
}
