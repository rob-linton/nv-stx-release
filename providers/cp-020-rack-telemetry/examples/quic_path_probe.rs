//! WP-M0-14 task 3 path probe: largest WebTransport datagram and loss over a real path (P-31: fsp01 host → card
//! `oob_net0`; P-30: card loopback). Test tooling on the pinned stack (quinn + web-transport-quinn, SEAM-18
//! OD-TEL-06 option (B)); run definitions in `tests/benchmarks/m0/telemetry/`.
//!
//! Modes (exactly one per run):
//! - `serve --bind <ip:port> [--iface <name>] --cert-out <path> [--max-seconds S] [--max-datagrams N]`: QUIC +
//!   WebTransport server.
//!   Writes its throwaway certificate (DER) to `--cert-out` and prints `nv-stx-probe-ready`; echoes every session
//!   datagram, counts receipts per size, stops after the first session ends or at S seconds or N datagrams, then
//!   prints a JSON result and `nv-stx-probe-serve-done`.
//! - `send --to <ip:port> --server-cert <path> [--sizes a,b,..] [--per-size K] [--pace-us P]`: one session to the
//!   server, ticket placeholder on the first bidirectional stream (SEAM-12 OD-NET-22 (a)), then K datagrams per size
//!   up to the session's datagram limit (re-read before each size: path MTU discovery can raise it), counting
//!   echoes. A size above the limit is reported `above_limit` and never sent.
//! - `loopback`: serve and send in one process on 127.0.0.1 (P-30, and the off-card self-test).
//!
//! Bounds are hard caps: `--max-seconds` ≤ 120, `--max-datagrams` ≤ 200,000, `--per-size` ≤ 20,000, at most 16
//! sizes, each 1..=65,527 bytes. Binds only 127.0.0.1, or (P-31 re-scoped, 19 November 2026) an RFC 1918 IPv4 address
//! given with `--iface <name>` that is the single IPv4 address that interface carries at start, read from the kernel;
//! never a wildcard (SEAM-12 INV-NET-01). A refused bind is `nv-stx-probe-unhealthy:bind-refused:<reason>`, exit 2.
//! 0-RTT refused (SEAM-12 INV-NET-06); no system roots, the sender trusts only `--server-cert`.
//!
//! A run that never gets a session, gets the wrong certificate, or loses every datagram prints
//! `nv-stx-probe-unhealthy:<reason>` and exits 2: NO DATA for the runner (`workload_health`), never a measurement.

#![forbid(unsafe_code)]
#![allow(clippy::print_stdout)] // a command-line probe reports its result lines on stdout (SEAM-01 §3.11)

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use web_transport_quinn::proto::ConnectRequest;

type Error = Box<dyn std::error::Error + Send + Sync>;

const ALPN_H3: &[u8] = b"h3";
const TICKET: &[u8] = b"nvstx-test-ticket-placeholder";
const MAX_SECONDS_CAP: u64 = 120;
const MAX_DATAGRAMS_CAP: u64 = 200_000;
const PER_SIZE_CAP: u64 = 20_000;
const MAX_SIZES: usize = 16;
const MAX_SIZE: usize = 65_527;
const DEFAULT_SIZES: [usize; 7] = [1_100, 1_200, 1_250, 1_300, 1_350, 1_400, 1_452];
// netlink (rtnetlink(7)) message and attribute codes for the RTM_GETADDR dump
const NLMSG_HDR: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const NLM_F_REQUEST_DUMP: u16 = 0x0001 | 0x0300;
const AF_INET: u8 = 2;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFADDRMSG: usize = 8;

/// A harness-health failure: printed as `nv-stx-probe-unhealthy:<reason>` and mapped to exit code 2 (NO DATA).
#[derive(Debug)]
struct Unhealthy(String);

impl std::fmt::Display for Unhealthy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "nv-stx-probe-unhealthy:{}", self.0)
    }
}

impl std::error::Error for Unhealthy {}

fn unhealthy(reason: &str) -> Error {
    Box::new(Unhealthy(reason.to_owned()))
}

fn fail(what: &str) -> Error {
    what.to_owned().into()
}

#[derive(Debug)]
struct ServeArgs {
    bind: SocketAddr,
    iface: Option<String>,
    cert_out: PathBuf,
    max_seconds: u64,
    max_datagrams: u64,
}

#[derive(Debug)]
struct SendArgs {
    to: SocketAddr,
    server_cert: PathBuf,
    sizes: Vec<usize>,
    per_size: u64,
    pace_us: u64,
}

fn value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i.saturating_add(1)).cloned())
}

fn bounded(args: &[String], flag: &str, default: u64, cap: u64) -> Result<u64, Error> {
    let v = match value(args, flag) {
        Some(s) => s
            .parse::<u64>()
            .map_err(|_| fail(&format!("{flag}: not a number")))?,
        None => default,
    };
    if v == 0 || v > cap {
        return Err(fail(&format!("{flag} must be 1..={cap}")));
    }
    Ok(v)
}

/// The bind decision, pure so tests inject the interface table: `iface_addrs` are the IPv4 addresses `iface` carries
/// now. The refusal names a reason only, never another address's value.
fn decide_bind(
    bind: SocketAddr,
    iface: Option<&str>,
    iface_addrs: &[Ipv4Addr],
) -> Result<SocketAddr, &'static str> {
    // SEAM-12 INV-NET-01: no wildcard or unspecified address; only loopback, or the one RFC 1918 IPv4 address the
    // named interface carries now (P-31 re-scoped, 19 November 2026: never a fixed or substitute address).
    let ip = match bind.ip() {
        IpAddr::V6(_) => return Err("ipv6"),
        IpAddr::V4(ip) => ip,
    };
    if ip.is_unspecified() {
        return Err("unspecified");
    }
    if ip == Ipv4Addr::LOCALHOST {
        return match iface {
            None => Ok(bind),
            Some(_) => Err("iface-given-for-loopback"),
        };
    }
    // `is_private` is exactly RFC 1918: 10/8, 172.16/12, 192.168/16
    if !ip.is_private() {
        return Err("not-rfc1918");
    }
    if iface.is_none() {
        return Err("iface-required");
    }
    match iface_addrs {
        [] => Err("iface-has-no-ipv4"),
        [only] if *only == ip => Ok(bind),
        [_] => Err("not-on-iface"),
        _ => Err("iface-has-several-ipv4"),
    }
}

/// `--bind` checked against `--iface`'s live table. No `SO_BINDTODEVICE`: rustix 1.1.6 has no setter for it, this
/// example forbids `unsafe` (so no raw `setsockopt`), and socket2's `bind_device` would add a dependency edge. The
/// listener holds only the exact address, refused unless it is that interface's only IPv4 address (Linux still
/// accepts that address's datagrams arriving on another interface; the address, not the device, is what is bound).
fn checked_bind(s: &str, iface: Option<&str>) -> Result<SocketAddr, Error> {
    let a: SocketAddr = s.parse().map_err(|_| fail("--bind: not ip:port"))?;
    let refused = |reason: &str| match iface {
        Some(name) => unhealthy(&format!("bind-refused:{reason} iface={name}")),
        None => unhealthy(&format!("bind-refused:{reason}")),
    };
    // the table is read only for a non-loopback IPv4 address with an interface named; otherwise it plays no part
    let addrs = match (iface, a.ip()) {
        (Some(name), IpAddr::V4(ip)) if ip.is_private() => iface_ipv4(name).map_err(refused)?,
        _ => Vec::new(),
    };
    decide_bind(a, iface, &addrs).map_err(refused)
}

/// The IPv4 addresses interface `name` carries now, from the kernel's own table: an `RTM_GETADDR` dump over
/// `NETLINK_ROUTE` (what glibc's `getifaddrs` does), kept to the interface index `SIOCGIFINDEX` gives for `name`.
/// rustix only (its `net` feature, already a dev-dependency), so no `unsafe` and no new crate.
fn iface_ipv4(name: &str) -> Result<Vec<Ipv4Addr>, &'static str> {
    use rustix::net::netlink::SocketAddrNetlink;
    use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketType, netdevice, sockopt};
    let probe = rustix::net::socket(AddressFamily::INET, SocketType::DGRAM, None)
        .map_err(|_| "iface-lookup-failed")?;
    let index = netdevice::name_to_index(&probe, name).map_err(|_| "iface-not-found")?;
    let nl = rustix::net::socket(AddressFamily::NETLINK, SocketType::RAW, None)
        .map_err(|_| "iface-lookup-failed")?;
    sockopt::set_socket_timeout(&nl, sockopt::Timeout::Recv, Some(Duration::from_secs(2)))
        .map_err(|_| "iface-lookup-failed")?;
    let seq: u32 = 0x5031_0001;
    let mut req = Vec::with_capacity(NLMSG_HDR + IFADDRMSG);
    req.extend_from_slice(&((NLMSG_HDR + IFADDRMSG) as u32).to_ne_bytes());
    req.extend_from_slice(&RTM_GETADDR.to_ne_bytes());
    req.extend_from_slice(&NLM_F_REQUEST_DUMP.to_ne_bytes());
    req.extend_from_slice(&seq.to_ne_bytes());
    req.extend_from_slice(&0u32.to_ne_bytes()); // port ID: the kernel assigns ours
    req.extend_from_slice(&[AF_INET, 0, 0, 0]); // ifaddrmsg: family, prefixlen, flags, scope
    req.extend_from_slice(&0u32.to_ne_bytes()); // ifa_index 0: the whole table, kept to `index` below
    rustix::net::sendto(&nl, &req, SendFlags::empty(), &SocketAddrNetlink::new(0, 0))
        .map_err(|_| "iface-lookup-failed")?;
    let mut out = Vec::new();
    let mut buf = vec![0u8; 32 * 1024];
    // bounded: a dump ends with NLMSG_DONE; a silent kernel hits the 2 s receive timeout
    for _ in 0..1_024 {
        let (n, full) = rustix::net::recv(&nl, &mut buf[..], RecvFlags::empty())
            .map_err(|_| "iface-lookup-failed")?;
        if full > n {
            return Err("iface-lookup-truncated");
        }
        if parse_addr_dump(buf.get(..n).unwrap_or_default(), seq, index, &mut out)? {
            return Ok(out);
        }
    }
    Err("iface-lookup-unbounded")
}

/// One `recv` of an `RTM_GETADDR` dump: appends the IPv4 address (`IFA_LOCAL`, else `IFA_ADDRESS`) of every
/// `RTM_NEWADDR` for interface `index`; `true` once `NLMSG_DONE` arrives.
fn parse_addr_dump(
    mut b: &[u8],
    seq: u32,
    index: u32,
    out: &mut Vec<Ipv4Addr>,
) -> Result<bool, &'static str> {
    let u16_at = |b: &[u8], i: usize| b.get(i..i + 2).map(|s| u16::from_ne_bytes([s[0], s[1]]));
    let u32_at = |b: &[u8], i: usize| {
        b.get(i..i + 4)
            .map(|s| u32::from_ne_bytes([s[0], s[1], s[2], s[3]]))
    };
    while !b.is_empty() {
        let (Some(len), Some(ty), Some(s)) = (u32_at(b, 0), u16_at(b, 4), u32_at(b, 8)) else {
            return Err("iface-lookup-malformed");
        };
        let len = len as usize;
        let Some(body) = b.get(NLMSG_HDR..len) else {
            return Err("iface-lookup-malformed");
        };
        if s == seq {
            match ty {
                NLMSG_DONE => return Ok(true),
                NLMSG_ERROR => return Err("iface-lookup-failed"),
                RTM_NEWADDR if body.first() == Some(&AF_INET) && u32_at(body, 4) == Some(index) => {
                    let (mut local, mut address) = (None, None);
                    let mut attrs = body.get(IFADDRMSG..).unwrap_or_default();
                    while let (Some(alen), Some(aty)) = (u16_at(attrs, 0), u16_at(attrs, 2)) {
                        let alen = usize::from(alen);
                        let Some(data) = attrs.get(4..alen) else {
                            return Err("iface-lookup-malformed");
                        };
                        if let Ok(v) = <[u8; 4]>::try_from(data) {
                            match aty {
                                IFA_LOCAL => local = Some(Ipv4Addr::from(v)),
                                IFA_ADDRESS => address = Some(Ipv4Addr::from(v)),
                                _ => {}
                            }
                        }
                        attrs = attrs.get(alen.next_multiple_of(4)..).unwrap_or_default();
                    }
                    out.extend(local.or(address));
                }
                _ => {}
            }
        }
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    Ok(false)
}

fn parse_serve(args: &[String]) -> Result<ServeArgs, Error> {
    let iface = value(args, "--iface");
    Ok(ServeArgs {
        bind: checked_bind(
            &value(args, "--bind").ok_or_else(|| fail("--bind is required"))?,
            iface.as_deref(),
        )?,
        iface,
        cert_out: PathBuf::from(
            value(args, "--cert-out").ok_or_else(|| fail("--cert-out is required"))?,
        ),
        max_seconds: bounded(args, "--max-seconds", 90, MAX_SECONDS_CAP)?,
        max_datagrams: bounded(args, "--max-datagrams", 20_000, MAX_DATAGRAMS_CAP)?,
    })
}

fn parse_sizes(s: Option<String>) -> Result<Vec<usize>, Error> {
    let sizes: Vec<usize> = match s {
        None => DEFAULT_SIZES.to_vec(),
        Some(s) => s
            .split(',')
            .map(|x| {
                x.trim()
                    .parse::<usize>()
                    .map_err(|_| fail("--sizes: not a number"))
            })
            .collect::<Result<_, _>>()?,
    };
    if sizes.is_empty() || sizes.len() > MAX_SIZES || sizes.iter().any(|z| *z == 0 || *z > MAX_SIZE)
    {
        return Err(fail("--sizes: 1..=16 sizes, each 1..=65527"));
    }
    Ok(sizes)
}

fn parse_send(args: &[String]) -> Result<SendArgs, Error> {
    Ok(SendArgs {
        to: value(args, "--to")
            .ok_or_else(|| fail("--to is required"))?
            .parse()
            .map_err(|_| fail("--to: not ip:port"))?,
        server_cert: PathBuf::from(
            value(args, "--server-cert").ok_or_else(|| fail("--server-cert is required"))?,
        ),
        sizes: parse_sizes(value(args, "--sizes"))?,
        per_size: bounded(args, "--per-size", 2_000, PER_SIZE_CAP)?,
        pace_us: bounded(args, "--pace-us", 200, 1_000_000)?,
    })
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            println!("{e}");
            if e.downcast_ref::<Unhealthy>().is_some() {
                std::process::ExitCode::from(2) // NO DATA for the runner
            } else {
                std::process::ExitCode::FAILURE
            }
        }
    }
}

fn run() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    match args.first().map(String::as_str) {
        Some("serve") => {
            let a = parse_serve(&args)?;
            rt.block_on(async {
                let (endpoint, cert) = server_endpoint(a.bind)?;
                std::fs::write(&a.cert_out, cert.as_ref())?;
                println!(
                    "nv-stx-probe-ready bind={} iface={} cert={}",
                    a.bind,
                    a.iface.as_deref().unwrap_or("-"),
                    a.cert_out.display()
                );
                let r = serve(endpoint, a.max_seconds, a.max_datagrams).await?;
                println!("{}", r.json());
                if r.datagrams == 0 {
                    // no session or no datagram before the deadline: the sender never reached us, so NO DATA
                    return Err(unhealthy("serve-no-datagrams"));
                }
                println!("nv-stx-probe-serve-done");
                Ok(())
            })
        }
        Some("send") => {
            let a = parse_send(&args)?;
            let cert = CertificateDer::from(std::fs::read(&a.server_cert)?);
            rt.block_on(async {
                let r = send(&a, cert).await;
                report_send(r)
            })
        }
        Some("loopback") => rt.block_on(loopback()),
        _ => Err(fail(
            "usage: quic_path_probe serve|send|loopback [flags] (see the module docs)",
        )),
    }
}

fn server_endpoint(bind: SocketAddr) -> Result<(quinn::Endpoint, CertificateDer<'static>), Error> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])?.self_signed(&key)?;
    let der = cert.der().clone();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_no_client_auth()
    .with_single_cert(
        vec![der.clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )?;
    tls.alpn_protocols = vec![ALPN_H3.to_vec()];
    // SEAM-12 INV-NET-06: no 0-RTT on any listener, QUIC included.
    tls.max_early_data_size = 0;
    let cfg = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    Ok((quinn::Endpoint::server(cfg, bind)?, der))
}

#[derive(Default)]
struct ServeResult {
    received_by_size: BTreeMap<usize, u64>,
    datagrams: u64,
    bytes: u64,
    duration_ms: u128,
    bounded_by: &'static str,
    /// Connections refused before the valid session (failed handshake, no CONNECT, wrong ticket): the listener sits on
    /// a shared management network, so a stray client must not end the run.
    rejected_attempts: u64,
}

impl ServeResult {
    fn json(&self) -> String {
        let per: Vec<String> = self
            .received_by_size
            .iter()
            .map(|(k, v)| format!("\"{k}\":{v}"))
            .collect();
        format!(
            "{{\"role\":\"serve\",\"received_by_size\":{{{}}},\"datagrams\":{},\"bytes\":{},\"duration_ms\":{},\"bounded_by\":\"{}\",\"rejected_attempts\":{}}}",
            per.join(","),
            self.datagrams,
            self.bytes,
            self.duration_ms,
            self.bounded_by,
            self.rejected_attempts
        )
    }
}

/// Completes one incoming connection into a session: QUIC/TLS handshake, the WebTransport CONNECT, then the ticket as
/// the first message on the first bidirectional stream (SEAM-12 OD-NET-22 (a)). Any failure rejects only this
/// connection.
async fn accept_session(incoming: quinn::Incoming) -> Result<web_transport_quinn::Session, Error> {
    let conn = incoming.await?;
    let request = web_transport_quinn::Request::accept(conn).await?;
    let session = request.ok().await?;
    let (mut send, mut recv) = session.accept_bi().await?;
    let ticket = recv.read_to_end(4_096).await?;
    if ticket != TICKET {
        send.write_all(b"ticket-bad").await?;
        send.finish()?;
        session.close(1, b"ticket");
        return Err(fail("first bidi stream did not carry the ticket"));
    }
    let mut ack = b"ticket-ok:".to_vec();
    ack.extend_from_slice(&ticket);
    send.write_all(&ack).await?;
    send.finish()?;
    Ok(session)
}

async fn serve(
    endpoint: quinn::Endpoint,
    max_seconds: u64,
    max_datagrams: u64,
) -> Result<ServeResult, Error> {
    let start = Instant::now();
    let deadline = start + Duration::from_secs(max_seconds);
    let mut r = ServeResult {
        bounded_by: "deadline",
        ..ServeResult::default()
    };
    let mut rejected = 0u64;
    let accepted = tokio::time::timeout_at(deadline.into(), async {
        // keep accepting until one connection completes the handshake, the CONNECT and the first-stream ticket
        loop {
            let incoming = endpoint
                .accept()
                .await
                .ok_or_else(|| fail("endpoint closed"))?;
            match accept_session(incoming).await {
                Ok(session) => return Ok::<_, Error>(session),
                Err(_) => rejected = rejected.saturating_add(1),
            }
        }
    })
    .await;
    r.rejected_attempts = rejected;
    let session = match accepted {
        Ok(s) => s?,
        Err(_) => {
            r.duration_ms = start.elapsed().as_millis();
            return Ok(r); // no valid session before the deadline: datagrams = 0, bounded_by = deadline
        }
    };
    loop {
        if r.datagrams >= max_datagrams {
            r.bounded_by = "max-datagrams";
            break;
        }
        let next = tokio::time::timeout_at(deadline.into(), session.read_datagram()).await;
        match next {
            Err(_) => break, // deadline
            Ok(Err(_)) => {
                r.bounded_by = "session-ended";
                break;
            }
            Ok(Ok(d)) => {
                let n = r.received_by_size.entry(d.len()).or_insert(0);
                *n = n.saturating_add(1);
                r.datagrams = r.datagrams.saturating_add(1);
                r.bytes = r
                    .bytes
                    .saturating_add(u64::try_from(d.len()).unwrap_or(u64::MAX));
                let _ = session.send_datagram(d); // echo; a full send buffer drops it (counted as loss by the sender)
            }
        }
    }
    session.close(0, b"done");
    endpoint.wait_idle().await;
    r.duration_ms = start.elapsed().as_millis();
    Ok(r)
}

#[derive(Default)]
struct SizeResult {
    sent: u64,
    echoed: u64,
    /// The session's datagram limit when this size came up (path MTU discovery can raise it during the run).
    limit: usize,
    /// The size exceeded `limit`, so nothing of this size was sent.
    above_limit: bool,
}

struct SendResult {
    max_datagram_size_start: usize,
    max_datagram_size_end: usize,
    per_size: BTreeMap<usize, SizeResult>,
}

fn pattern(len: usize, seed: u8) -> Bytes {
    (0..len)
        .map(|i| u8::try_from(i % 251).unwrap_or(0) ^ seed)
        .collect::<Vec<u8>>()
        .into()
}

async fn send(a: &SendArgs, server_cert: CertificateDer<'static>) -> Result<SendResult, Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(server_cert)?; // the only root: the server's own certificate, copied from its --cert-out
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN_H3.to_vec()];
    let bind: SocketAddr = if a.to.ip().is_loopback() {
        "127.0.0.1:0".parse()?
    } else {
        "0.0.0.0:0".parse()?
    };
    let mut client = quinn::Endpoint::client(bind)?;
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls)?,
    )));
    let conn = tokio::time::timeout(Duration::from_secs(10), async {
        Ok::<_, Error>(client.connect(a.to, "localhost")?.await?)
    })
    .await
    .map_err(|_| fail("session-timeout"))??;
    let url: url::Url = "https://localhost/v1/telemetry/probe".parse()?;
    let session = web_transport_quinn::Session::connect(conn, ConnectRequest::new(url)).await?;
    // SEAM-12 OD-NET-22: default (a), the ticket is the first message on the first bidirectional stream.
    let (mut s, mut r) = session.open_bi().await?;
    s.write_all(TICKET).await?;
    s.finish()?;
    let mut expected = b"ticket-ok:".to_vec();
    expected.extend_from_slice(TICKET);
    if r.read_to_end(4_096).await? != expected {
        return Err(fail("ticket-not-echoed"));
    }
    let max_start = session.max_datagram_size();
    let mut per_size = BTreeMap::new();
    for (i, &size) in a.sizes.iter().enumerate() {
        let limit = session.max_datagram_size();
        let mut res = SizeResult {
            limit,
            ..SizeResult::default()
        };
        if size > limit {
            // never sent: above the session's current datagram limit
            res.above_limit = true;
            per_size.insert(size, res);
            continue;
        }
        let seed = u8::try_from(i % 251).unwrap_or(0);
        let payload = pattern(size, seed);
        let echoed = std::cell::Cell::new(0u64); // shared with the collector; read after the drain window
        let collect = async {
            while let Ok(d) = session.read_datagram().await {
                if d == payload {
                    echoed.set(echoed.get().saturating_add(1));
                }
            }
        };
        let sending = async {
            let mut sent = 0u64;
            for _ in 0..a.per_size {
                if session.send_datagram(payload.clone()).is_ok() {
                    sent = sent.saturating_add(1);
                }
                tokio::time::sleep(Duration::from_micros(a.pace_us)).await;
            }
            tokio::time::sleep(Duration::from_millis(500)).await; // drain window for late echoes
            sent
        };
        // the collector only ends if the session ends; either way the counts so far are kept
        let sent = tokio::select! {
            s = sending => s,
            () = collect => 0,
        };
        res.sent = sent;
        res.echoed = echoed.get();
        per_size.insert(size, res);
    }
    let max_end = session.max_datagram_size();
    session.close(0, b"done");
    client.wait_idle().await;
    Ok(SendResult {
        max_datagram_size_start: max_start,
        max_datagram_size_end: max_end,
        per_size,
    })
}

fn report_send(r: Result<SendResult, Error>) -> Result<(), Error> {
    let r = match r {
        Ok(r) => r,
        Err(e) => {
            let reason = e.to_string().replace(char::is_whitespace, "-");
            return Err(unhealthy(&format!(
                "session:{}",
                reason.chars().take(80).collect::<String>()
            )));
        }
    };
    let measured: Vec<&SizeResult> = r
        .per_size
        .values()
        .filter(|s| !s.above_limit && s.sent > 0)
        .collect();
    if measured.is_empty() || measured.iter().all(|s| s.echoed == 0) {
        return Err(unhealthy("all-lost")); // the path carried nothing: NO DATA, not a datagram-size result
    }
    let per: Vec<String> = r
        .per_size
        .iter()
        .map(|(k, s)| {
            let lost = s.sent.saturating_sub(s.echoed);
            let ppm = lost.saturating_mul(1_000_000).checked_div(s.sent).unwrap_or(0);
            format!(
                "\"{k}\":{{\"sent\":{},\"echoed\":{},\"round_trip_loss_ppm\":{ppm},\"limit\":{},\"above_limit\":{}}}",
                s.sent, s.echoed, s.limit, s.above_limit
            )
        })
        .collect();
    println!(
        "{{\"role\":\"send\",\"max_datagram_size_start\":{},\"max_datagram_size_end\":{},\"per_size\":{{{}}}}}",
        r.max_datagram_size_start,
        r.max_datagram_size_end,
        per.join(",")
    );
    println!("nv-stx-probe-send-done");
    Ok(())
}

async fn loopback() -> Result<(), Error> {
    let bind: SocketAddr = "127.0.0.1:0".parse()?;
    let (endpoint, cert) = server_endpoint(bind)?;
    let addr = endpoint.local_addr()?;
    let server = tokio::spawn(serve(endpoint, 60, 50_000));
    let a = SendArgs {
        to: addr,
        server_cert: PathBuf::new(),
        sizes: DEFAULT_SIZES.to_vec(),
        per_size: 500,
        pace_us: 100,
    };
    let sent = send(&a, cert).await;
    let s = server.await??;
    println!("{}", s.json());
    report_send(sent)?;
    println!("nv-stx-probe-loopback-ok");
    Ok(())
}

/// SEAM-12 INV-NET-01 deny and allow cases of the P-31 bind (network exposure), on injected interface tables, plus
/// the kernel reader checked against the loopback interface every Linux host carries.
#[cfg(test)]
mod tests {
    use super::*;

    const OOB: &str = "oob_net0";

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn deny_public_address_even_when_the_interface_carries_it() {
        let r = decide_bind(sa("8.8.8.8:7446"), Some(OOB), &[ip("8.8.8.8")]);
        assert_eq!(r, Err("not-rfc1918"));
    }

    #[test]
    fn deny_rfc1918_address_not_on_the_interface() {
        let r = decide_bind(sa("10.9.1.2:7446"), Some(OOB), &[ip("192.168.20.6")]);
        assert_eq!(r, Err("not-on-iface"));
    }

    #[test]
    fn deny_rfc1918_address_without_iface() {
        let r = decide_bind(sa("192.168.20.6:7446"), None, &[ip("192.168.20.6")]);
        assert_eq!(r, Err("iface-required"));
    }

    #[test]
    fn deny_interface_with_two_ipv4() {
        let two = [ip("192.168.20.6"), ip("192.168.20.7")];
        let r = decide_bind(sa("192.168.20.6:7446"), Some(OOB), &two);
        assert_eq!(r, Err("iface-has-several-ipv4"));
    }

    #[test]
    fn deny_interface_with_zero_ipv4() {
        let r = decide_bind(sa("192.168.20.6:7446"), Some(OOB), &[]);
        assert_eq!(r, Err("iface-has-no-ipv4"));
    }

    #[test]
    fn deny_unspecified_with_or_without_iface() {
        assert_eq!(
            decide_bind(sa("0.0.0.0:7446"), None, &[]),
            Err("unspecified")
        );
        let r = decide_bind(sa("0.0.0.0:7446"), Some(OOB), &[ip("0.0.0.0")]);
        assert_eq!(r, Err("unspecified"));
    }

    #[test]
    fn deny_ipv6_including_the_wildcard() {
        assert_eq!(decide_bind(sa("[::]:7446"), None, &[]), Err("ipv6"));
        assert_eq!(decide_bind(sa("[::1]:7446"), Some(OOB), &[]), Err("ipv6"));
    }

    #[test]
    fn deny_iface_with_loopback() {
        let r = decide_bind(sa("127.0.0.1:7446"), Some("lo"), &[ip("127.0.0.1")]);
        assert_eq!(r, Err("iface-given-for-loopback"));
    }

    #[test]
    fn allow_loopback_without_iface() {
        let r = decide_bind(sa("127.0.0.1:7446"), None, &[]);
        assert_eq!(r, Ok(sa("127.0.0.1:7446")));
    }

    #[test]
    fn allow_the_single_ipv4_of_the_interface() {
        // oob_net0 carrying exactly 192.168.20.6/24
        let r = decide_bind(sa("192.168.20.6:7446"), Some(OOB), &[ip("192.168.20.6")]);
        assert_eq!(r, Ok(sa("192.168.20.6:7446")));
    }

    #[test]
    fn kernel_table_of_lo_holds_127_0_0_1() {
        // independent oracle for the netlink reader: the kernel's loopback interface carries 127.0.0.1
        let lo = iface_ipv4("lo").unwrap();
        assert!(lo.contains(&Ipv4Addr::LOCALHOST), "{lo:?}");
    }

    #[test]
    fn unknown_iface_is_a_no_data_refusal() {
        let e = checked_bind("10.9.1.2:7446", Some("nvstxnoif0")).unwrap_err();
        let u = e.downcast_ref::<Unhealthy>().expect("exit-2 refusal");
        assert_eq!(u.0, "bind-refused:iface-not-found iface=nvstxnoif0");
    }

    #[test]
    fn missing_iface_is_a_no_data_refusal() {
        let e = checked_bind("10.9.1.2:7446", None).unwrap_err();
        assert_eq!(
            e.to_string(),
            "nv-stx-probe-unhealthy:bind-refused:iface-required"
        );
    }
}
