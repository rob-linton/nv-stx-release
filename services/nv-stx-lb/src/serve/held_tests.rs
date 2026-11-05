//! The held-bytes bound (SEAM-07 §3.3 "rustls receive-buffer use before the SigV4 verdict", 0.5), in the handshake
//! and head phases: the respond tier (no TLS) and the wiring tier. #608's `serve/tests.rs` stays as it is (the XO's
//! ruling of 5 November 2026), so the helpers these tests need are private copies of its own.
//!
//! The wiring tier uses no crafted bytes (the XO's final ruling on Q1 and Q2, 5 November 2026): records come only from
//! standard rustls clients over a real loopback socket, which frame every record themselves, and the bound is lowered
//! through the test-only `Limits.held_below`. Every figure is a hand-computed literal: a standard client's write of n
//! plaintext bytes is one TLS 1.3 record of 5 + n + 1 + 16 bytes (header, content, inner content type, AEAD tag). The
//! tracker tier is `held::tests`.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    reason = "tests; stderr carries the forced-partial-write count for the run log"
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_net::tls::{CertResolver, ServerIdentity, TlsPolicyId, server_config};
use nv_stx_types::id::RequestId;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpSocket};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::gate::{Gate, Limits};
use super::held::{self, trace};
use super::hello::{HandshakeRefused, HelloRefusal};
use super::respond::{
    Entropy, HEAD_MAX, Head, HeadSource, Outcome, connection, head_outcome, read_head, render,
};
use crate::admission::fixtures;

// ---- private copies of serve/tests.rs's helpers ---------------------------------------------------------------------

/// The SNI name in the fixture leaf's SAN (`fixtures::service_id`).
const NAME: &str = "lb.bed.invalid";

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("harness: a tokio runtime")
}

fn now_s() -> u64 {
    crate::admission::system_now_ms().expect("harness: clock") / 1000
}

fn name() -> ServerName<'static> {
    ServerName::try_from(NAME).expect("name")
}

/// A resolver for [`NAME`] alone (the bed resolver's lookup rule, without its file checks).
#[derive(Debug)]
struct One(Arc<CertifiedKey>);
impl CertResolver for One {
    fn resolve(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        (sni == NAME).then(|| Arc::clone(&self.0))
    }
}

/// nv-stx-net's `tls.s3` server configuration over [`One`], and the issuer the client trusts.
fn s3_config() -> (rustls::ServerConfig, CertificateDer<'static>) {
    let s = fixtures::service_id(now_s());
    let chain = CertificateDer::pem_slice_iter(s.chain_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("chain");
    let key = PrivateKeyDer::from_pem_slice(s.key_pem.as_bytes()).expect("key");
    let key = rustls::crypto::aws_lc_rs::default_provider()
        .key_provider
        .load_private_key(key)
        .expect("key");
    let issuer = chain[1].clone();
    let ck = Arc::new(CertifiedKey::new(chain, key));
    let cfg = server_config(
        TlsPolicyId::S3,
        ServerIdentity::Endpoints(Arc::new(One(ck))),
    )
    .expect("tls.s3");
    (cfg, issuer)
}

/// The `tls.s3` acceptor and the issuer the client trusts.
fn acceptor() -> (TlsAcceptor, CertificateDer<'static>) {
    let (cfg, issuer) = s3_config();
    (TlsAcceptor::from(Arc::new(cfg)), issuer)
}

/// The standard rustls TLS 1.3 client on aws-lc-rs, trusting only `issuer`, with rustls's default key-exchange
/// groups.
fn standard(issuer: &CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(issuer.clone()).expect("anchor");
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("tls13")
    .with_root_certificates(roots)
    .with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(c)
}

/// Serves one connection accepted on `l` with `connection` under `limits` on this thread's runtime; returns the
/// outcome's handle.
fn serve_on(
    l: TcpListener,
    limits: Limits,
    acceptor: TlsAcceptor,
) -> tokio::task::JoinHandle<Outcome> {
    tokio::spawn(async move {
        let (tcp, peer) = l.accept().await.expect("harness: accept");
        let gate = Gate::new(limits);
        let permit = gate.admit(peer.ip()).expect("admitted");
        connection(tcp, acceptor, gate, limits, permit, Entropy::new()).await
    })
}

/// The request id a 503 carries: exactly one `x-amz-request-id` header that parses back as a `RequestId` in its
/// canonical `rq_` spelling.
fn assert_minted(response: &[u8]) -> RequestId {
    let text = String::from_utf8(response.to_vec()).expect("ascii");
    let (head, _) = text.split_once("\r\n\r\n").expect("a head");
    let values: Vec<&str> = head
        .lines()
        .filter_map(|l| l.split_once(": "))
        .filter(|(n, _)| n.eq_ignore_ascii_case("x-amz-request-id"))
        .map(|(_, v)| v)
        .collect();
    assert_eq!(values.len(), 1, "one x-amz-request-id header: {head}");
    let id: RequestId = values[0].parse().expect("the header parses as a RequestId");
    assert_eq!(id.to_string(), values[0], "the canonical spelling");
    id
}

/// The SEAM-07 seam document (an oracle this module did not write).
fn seam07() -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../PLANS/architecture/seams/SEAM-07-s3-api.md"),
    )
    .expect("harness: SEAM-07")
}

/// The cells of the first table row of `doc` whose first cell is `first`.
fn row(doc: &str, first: &str) -> Vec<String> {
    let line = doc
        .lines()
        .find(|l| l.starts_with(&format!("| {first} |")))
        .unwrap_or_else(|| panic!("harness: no row {first}"));
    line.trim_matches('|')
        .split(" | ")
        .map(|c| c.trim().to_owned())
        .collect()
}

// ---- verbatim copies of #608's client configurations (Q10; `w_hs2_config_is_608s_unchanged` guards them) -----------
// serve/tests.rs L312-L380 (`client_config`, `client_hello_len`, `padded_alpn`, `pad_alpn_for`) and L432-L452
// (`hrr_config`) at 9d30a81a. Only public `ClientConfig` and `CryptoProvider` fields; no record layer, writer or
// transport shim; rustls frames every record itself.

/// A TLS 1.3 client configuration trusting `issuer`, offering `alpn`, with X25519MLKEM768 first and X25519 second,
/// as a post-quantum client sends them: a key share for each. The workspace builds rustls without
/// `prefer-post-quantum`, so its default list starts with X25519 and would send no hybrid share.
fn client_config(
    issuer: &CertificateDer<'static>,
    alpn: Vec<Vec<u8>>,
) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(issuer.clone()).expect("anchor");
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::X25519,
    ];
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = alpn;
    Arc::new(c)
}

/// The declared length of the ClientHello a client with `cfg` sends: its first record's handshake header.
fn client_hello_len(cfg: &Arc<rustls::ClientConfig>) -> u32 {
    let mut c = rustls::ClientConnection::new(Arc::clone(cfg), name()).expect("harness: client");
    let mut out = Vec::new();
    while c.wants_write() {
        c.write_tls(&mut out).expect("harness: hello");
    }
    assert_eq!((out[0], out[5]), (22, 1), "harness: a ClientHello record");
    u32::from_be_bytes([0, out[6], out[7], out[8]])
}

/// ALPN tokens that pad the ClientHello to exactly `target` declared bytes: `http/1.1` (the one `tls.s3` serves)
/// first, then unique filler tokens. Each token adds its length plus one byte.
fn padded_alpn(issuer: &CertificateDer<'static>, target: u32) -> Vec<Vec<u8>> {
    pad_alpn_for(|a| client_config(issuer, a), target)
}

fn pad_alpn_for(
    make: impl Fn(Vec<Vec<u8>>) -> Arc<rustls::ClientConfig>,
    target: u32,
) -> Vec<Vec<u8>> {
    let mut alpn = vec![b"http/1.1".to_vec()];
    let base = client_hello_len(&make(alpn.clone()));
    let mut extra = usize::try_from(
        target
            .checked_sub(base)
            .expect("harness: the base hello fits"),
    )
    .expect("harness: usize");
    let mut i = 0;
    while extra > 0 {
        // a token costs 2..=256 bytes; never leave 1 byte, which no token can fill
        let cost = match extra {
            257 => 128,
            e if e > 256 => 256,
            e => e,
        };
        assert!(cost >= 2, "harness: {extra} bytes cannot be padded");
        let mut t = format!("p{i:04}").into_bytes();
        t.resize(cost - 1, b'x');
        alpn.push(t);
        extra -= cost;
        i += 1;
    }
    alpn
}

/// A TLS 1.3 client configuration whose first ClientHello draws a HelloRetryRequest from `tls.s3`: its one key share
/// is for secp384r1, which `tls.s3` does not offer, and X25519 is in its supported groups. rustls answers the HRR
/// with a second ClientHello carrying an X25519 share.
fn hrr_config(issuer: &CertificateDer<'static>, alpn: Vec<Vec<u8>>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(issuer.clone()).expect("anchor");
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
        rustls::crypto::aws_lc_rs::kx_group::X25519,
    ];
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = alpn;
    Arc::new(c)
}

// ---- the wiring tier ------------------------------------------------------------------------------------------------

/// [`Limits::s3`] with the held-bytes bound at `below`, in both phases.
fn held_below(below: usize) -> Limits {
    Limits {
        held_below: below,
        ..Limits::s3()
    }
}

/// One complete head of `len` bytes: the request line, a padded `Host` line and the end-of-head marker.
fn padded_head(len: usize) -> Vec<u8> {
    let mut h = b"GET / HTTP/1.1\r\nHost: ".to_vec();
    h.resize(len - 4, b'h');
    h.extend_from_slice(b"\r\n\r\n");
    assert_eq!(h.len(), len, "harness");
    h
}

/// The (type, body length) of each record a client with `cfg` writes first: its own ClientHello as rustls frames it.
/// The harness reads the client's output; it frames nothing.
fn first_flight(cfg: &Arc<rustls::ClientConfig>) -> Vec<(u8, usize)> {
    let mut c = rustls::ClientConnection::new(Arc::clone(cfg), name()).expect("harness: client");
    let mut out = Vec::new();
    while c.wants_write() {
        c.write_tls(&mut out).expect("harness: hello");
    }
    let mut records = Vec::new();
    let mut rest = out.as_slice();
    while rest.len() >= 5 {
        let len = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        records.push((rest[0], len));
        rest = &rest[(5 + len).min(rest.len())..];
    }
    assert!(rest.is_empty(), "harness: whole records");
    records
}

/// L: the body length of the first record a client with `cfg` writes, measured twice (two values are NO DATA).
fn first_record_body(cfg: &Arc<rustls::ClientConfig>) -> usize {
    let a = first_flight(cfg);
    let b = first_flight(cfg);
    assert_eq!(
        a[0], b[0],
        "NO DATA: the ClientHello's record length is not stable"
    );
    a[0].1
}

/// One connection's result.
struct Run {
    outcome: Outcome,
    /// The client's handshake result.
    tls: Result<(), String>,
    /// The bytes the client read after its writes, and how the read ended.
    got: Vec<u8>,
    read: std::io::Result<usize>,
    /// The negotiated cipher suite, when the handshake completed.
    suite: Option<rustls::CipherSuite>,
    /// The bound the run used, and the client's first-record body length L.
    below: usize,
    l: usize,
    trace: trace::Trace,
}

/// How the client side of a run behaves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Client {
    /// Connects and drives its handshake at once.
    Plain,
    /// A small receive buffer on the client and a small send buffer on the listener (inherited by the accepted
    /// socket), and the client reads the server's flight only after 200 ms: aims at partial server writes (MH10p).
    SmallBuffers,
}

/// One connection: a client with `make(issuer)` that, once its handshake completes, writes `writes` (each flushed)
/// and reads to the end, against `connection` under `limits(L)`. The server runs on this thread, so the trace is this
/// connection's.
fn run(
    make: impl FnOnce(&CertificateDer<'static>) -> Arc<rustls::ClientConfig>,
    limits: impl FnOnce(usize) -> Limits,
    writes: &[Vec<u8>],
    client: Client,
) -> Run {
    rt().block_on(async {
        let (acc, issuer) = acceptor();
        let cfg = make(&issuer);
        let l = first_record_body(&cfg);
        let limits = limits(l);
        let small = client == Client::SmallBuffers;
        let listener = {
            let s = TcpSocket::new_v4().expect("harness: socket");
            if small {
                s.set_send_buffer_size(1).expect("harness: SO_SNDBUF");
            }
            s.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .expect("harness: bind");
            s.listen(1).expect("harness: listen")
        };
        let addr = listener.local_addr().expect("addr");
        let server = serve_on(listener, limits, acc);
        let tcp = {
            let s = TcpSocket::new_v4().expect("harness: socket");
            if small {
                s.set_recv_buffer_size(1).expect("harness: SO_RCVBUF");
            }
            s.connect(addr).await.expect("connect")
        };
        tcp.set_nodelay(true).expect("nodelay");
        let connect = TlsConnector::from(cfg).connect(name(), tcp);
        let tls = if small {
            let mut fut = std::pin::pin!(connect);
            let first =
                std::future::poll_fn(|cx| std::task::Poll::Ready(fut.as_mut().poll(cx))).await;
            match first {
                std::task::Poll::Ready(r) => r,
                std::task::Poll::Pending => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    fut.await
                }
            }
        } else {
            connect.await
        };
        let (tls, got, read, suite) = match tls {
            Ok(mut c) => {
                let suite = c.get_ref().1.negotiated_cipher_suite().map(|s| s.suite());
                for w in writes {
                    c.write_all(w).await.expect("write");
                    c.flush().await.expect("flush");
                }
                let mut got = Vec::new();
                let read = c.read_to_end(&mut got).await;
                (Ok(()), got, read, suite)
            }
            Err(e) => (Err(e.to_string()), Vec::new(), Ok(0), None),
        };
        let outcome = server.await.expect("server");
        Run {
            outcome,
            tls,
            got,
            read,
            suite,
            below: limits.held_below,
            l,
            trace: trace::get(),
        }
    })
}

/// The standard client under `limits`, writing `writes` (the head-phase tests).
fn head_run(limits: Limits, writes: &[Vec<u8>]) -> Run {
    run(standard, |_| limits, writes, Client::Plain)
}

/// A small GET head (41 bytes: one record of 5 + 41 + 17 = 63).
fn small_get() -> Vec<u8> {
    b"GET / HTTP/1.1\r\nHost: lb.bed.invalid\r\n\r\n".to_vec()
}

/// The run was answered with the 503 and its own minted request id.
fn assert_answered(r: &Run) {
    assert!(r.tls.is_ok(), "the handshake completed: {:?}", r.tls);
    assert!(r.read.is_ok(), "a clean close: {:?}", r.read);
    let id = assert_minted(&r.got);
    assert_eq!(r.got, render(false, &id));
    assert_eq!(
        r.outcome,
        Outcome::Answered {
            head_only: false,
            capped: false,
            request_id: id
        }
    );
}

/// The run was refused in the handshake phase with `handshake_bytes`: no code, no ServerHello (the server wrote
/// nothing), the client's handshake failed.
fn assert_refused_in_the_handshake(r: &Run) {
    assert_eq!(
        r.outcome,
        Outcome::HelloRefused(HelloRefusal::HandshakeBytes),
        "bound {}, L {}",
        r.below,
        r.l
    );
    assert_eq!(r.outcome.code(), None);
    assert_eq!(r.outcome.name(), "refused_client_hello");
    assert_eq!(HelloRefusal::HandshakeBytes.label(), "handshake_bytes");
    assert!(r.tls.is_err(), "the client's handshake failed");
    assert_eq!(r.trace.writes, 0, "no ServerHello: {:?}", r.trace);
    assert_eq!(r.trace.handoff, None, "the handshake never completed");
}

/// W1 DENY (with V1): the handshake passes at its edge (B = 6 + L, the standard client's ClientHello record is 5 + L)
/// and a head of 2 × B bytes (one record of 5 + 2B + 17) is refused on that record's header: `HeadRefused
/// (HeadHeldBytes)`, label `head_held_bytes`, no code, nothing rendered, a TCP reset. V1: the head phase handed rustls
/// exactly the 5 header bytes, never the body.
#[test]
fn head_held_bytes_w1_deny_at_a_lowered_bound() {
    let b = 6 + first_record_body(&standard(&s3_config().1));
    let r = head_run(held_below(b), &[padded_head(2 * b)]);
    assert_eq!(r.l + 6, b, "NO DATA: L differs between configurations");
    assert!(
        r.tls.is_ok(),
        "the handshake passed at its edge: {:?}",
        r.tls
    );
    assert_eq!(
        r.trace.handed, 5,
        "V1: the header only, never the body: {:?}",
        r.trace
    );
    assert_eq!(r.outcome, Outcome::HeadRefused(HelloRefusal::HeadHeldBytes));
    assert_eq!(r.outcome.name(), "refused_head");
    assert_eq!(r.outcome.code(), None);
    assert_eq!(HelloRefusal::HeadHeldBytes.label(), "head_held_bytes");
    assert!(r.got.is_empty(), "nothing rendered: {:?}", r.got);
    assert_eq!(
        r.read.expect_err("a reset").kind(),
        std::io::ErrorKind::ConnectionReset
    );
}

/// W1 PRESERVE: a 100-byte head under `Limits::s3()`'s bound is answered with the 503, after the head phase handed
/// rustls the whole record, 5 + 117 (the positive control of V1's count).
#[test]
fn head_held_bytes_w1_preserve_at_the_production_bound() {
    let r = head_run(Limits::s3(), &[padded_head(100)]);
    assert_answered(&r);
    assert_eq!(r.trace.handed, 122, "{:?}", r.trace);
}

/// W3 (V2): a standard client's 100-byte and then 50-byte write (one head, its end marker in the second), flushed
/// between them, are records of 5 + 117 and 5 + 67 bytes. No head-phase read crosses a record boundary: every
/// boundary (5, 122, 127, 194) is a running total of the reads, and the reads add up to 194. Exact read sizes are not
/// asserted: TCP may split a body.
#[test]
fn head_held_bytes_w3_head_reads_are_record_granular() {
    let head = padded_head(150);
    let (first, second) = head.split_at(100);
    assert!(
        !first.windows(4).any(|w| w == b"\r\n\r\n"),
        "harness: the marker is in the second write"
    );
    let r = head_run(Limits::s3(), &[first.to_vec(), second.to_vec()]);
    assert!(r.read.is_ok(), "a clean close: {:?}", r.read);
    let id = assert_minted(&r.got);
    assert!(
        matches!(r.outcome, Outcome::Answered { request_id, .. } if request_id == id),
        "{:?}",
        r.outcome
    );
    let trace = r.trace;
    assert!(
        trace.reads <= trace::KEPT,
        "harness: every read kept: {trace:?}"
    );
    let mut totals = Vec::new();
    let mut sum = 0;
    for n in &trace.sizes[..trace.reads] {
        sum += n;
        totals.push(sum);
    }
    for boundary in [5, 122, 127, 194] {
        assert!(
            totals.contains(&boundary),
            "a read crosses the record boundary at {boundary}: {:?}",
            &trace.sizes[..trace.reads]
        );
    }
    assert_eq!(trace.handed, 194, "{trace:?}");
}

/// C1, PRESERVE only, standard client: a 4 KiB head written one byte at a time, each flushed (4,096 records of
/// 5 + 1 + 17 = 23 bytes, 94,208 in all), is answered with the 503: every record yields plaintext, so the bound holds
/// per window, never cumulatively (a cumulative cap would refuse it at 28,672).
#[test]
fn head_held_bytes_c1_one_byte_records_are_answered() {
    let writes: Vec<Vec<u8>> = padded_head(4_096).into_iter().map(|b| vec![b]).collect();
    let r = head_run(Limits::s3(), &writes);
    assert_answered(&r);
    assert_eq!(r.trace.handed, 94_208, "{:?}", r.trace);
}

/// W-HS1 DENY: at B = 5 + L the standard client's ClientHello record (5 + L) is refused on its header, before rustls
/// is handed its body: `HelloRefused(HandshakeBytes)` (`handshake_bytes`, the owner's fix (1)), no code, no
/// ServerHello.
#[test]
fn held_bytes_w_hs1_deny_on_the_hello_records_header() {
    let r = run(
        standard,
        |l| held_below(5 + l),
        &[small_get()],
        Client::Plain,
    );
    assert_eq!(
        first_flight(&standard(&s3_config().1)).len(),
        1,
        "harness: one ClientHello record"
    );
    assert_refused_in_the_handshake(&r);
}

/// V-HS1: in the same run, rustls was handed exactly the record's 5 header bytes, never its body.
#[test]
fn held_bytes_v_hs1_rustls_got_the_header_only() {
    let r = run(
        standard,
        |l| held_below(5 + l),
        &[small_get()],
        Client::Plain,
    );
    assert_eq!(
        r.outcome,
        Outcome::HelloRefused(HelloRefusal::HandshakeBytes)
    );
    assert_eq!(r.trace.hs_handed, 5, "{:?}", r.trace);
}

/// W-HS1 PRESERVE: at B = 6 + L the handshake completes and a small GET head is answered with the 503 (the head's
/// window, the carried Finished plus 63 bytes, is under B).
#[test]
fn held_bytes_w_hs1_preserve_one_byte_above() {
    let r = run(
        standard,
        |l| held_below(6 + l),
        &[small_get()],
        Client::Plain,
    );
    assert!(
        r.below > 74 + 63,
        "harness: the head fits under B = {}",
        r.below
    );
    assert_answered(&r);
}

/// W-HS1 PRESERVE at the production bound: `Limits::s3()` gets the same answer.
#[test]
fn held_bytes_w_hs1_preserve_at_the_production_bound() {
    let r = run(standard, |_| Limits::s3(), &[small_get()], Client::Plain);
    assert_answered(&r);
}

/// W-HS2's client: #608's case (vi) configuration, `client_config(issuer, padded_alpn(issuer, 16_384))`, reused
/// unchanged (Q10). Its ClientHello declares exactly the cap (16,384), so its message is 16,388 bytes, and rustls
/// frames it itself as two records of 16,384 and 4: one message open across two records. The test frames no byte.
/// Harness checks (NO DATA otherwise): the declared length, and exactly those two records.
fn split_hello(issuer: &CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let cfg = client_config(issuer, padded_alpn(issuer, 16_384));
    assert_eq!(
        client_hello_len(&cfg),
        16_384,
        "NO DATA: the padded ClientHello"
    );
    assert_eq!(
        first_flight(&cfg),
        [(22, 16_384), (22, 4)],
        "NO DATA: rustls framed the ClientHello otherwise"
    );
    cfg
}

/// W-HS2 DENY: at B = 16,398 the split ClientHello is refused on record 2's header (16,389 + 5 + 4 = 16,398): the
/// message is open at record 1's end, so nothing was reset. rustls was handed record 1 and record 2's header.
#[test]
fn held_bytes_w_hs2_deny_on_the_second_records_header() {
    let r = run(
        split_hello,
        |_| held_below(16_398),
        &[small_get()],
        Client::Plain,
    );
    assert_refused_in_the_handshake(&r);
    assert_eq!(r.trace.hs_handed, 16_389 + 5, "{:?}", r.trace);
}

/// W-HS2 PRESERVE: at B = 16,399 the same client completes and is answered with the 503.
#[test]
fn held_bytes_w_hs2_preserve_one_byte_above() {
    let r = run(
        split_hello,
        |_| held_below(16_399),
        &[small_get()],
        Client::Plain,
    );
    assert_answered(&r);
}

/// The text of `fn {name}` in `src` with its doc comment: from the first `///` line above it to its closing `}`.
fn item(src: &str, name: &str) -> String {
    let lines: Vec<&str> = src.lines().collect();
    let open = format!("fn {name}(");
    let starts: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].starts_with(&open))
        .collect();
    assert_eq!(starts.len(), 1, "harness: one fn {name}");
    let mut from = starts[0];
    while from > 0 && lines[from - 1].starts_with("///") {
        from -= 1;
    }
    let to = (starts[0]..lines.len())
        .find(|&i| lines[i] == "}")
        .expect("harness: the closing brace");
    lines[from..=to].join("\n")
}

/// Q10's drift guard: each configuration function copied from #608's `serve/tests.rs` is byte-identical to its
/// original, doc comment included. An edit to either side fails here.
#[test]
fn held_bytes_w_hs2_config_is_608s_unchanged() {
    let theirs = include_str!("tests.rs");
    let ours = include_str!("held_tests.rs");
    for f in [
        "client_config",
        "client_hello_len",
        "padded_alpn",
        "pad_alpn_for",
        "hrr_config",
    ] {
        let t = item(theirs, f);
        assert!(t.lines().count() > 3, "harness: {f}");
        assert_eq!(item(ours, f), t, "{f} drifted from serve/tests.rs");
    }
}

/// The client Finished's record length for `suite`: 5 + 4 + the hash length + 1 + 16.
fn finished_wire(suite: Option<rustls::CipherSuite>) -> usize {
    let hash = match suite {
        Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384) => 48,
        Some(
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
            | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ) => 32,
        other => panic!("harness: suite {other:?}"),
    };
    5 + 4 + hash + 1 + 16
}

/// The write observer as the handshake-phase reads saw it: every read of a plaintext handshake record (the
/// ClientHellos) before the server's encrypted write, every read of an encrypted record (the Finished) after it, and
/// the flag set at the handoff. Returns the handshake bytes and the encrypted bytes handed.
fn assert_observer(r: &Run) -> (usize, usize) {
    observer_of(r.trace)
}

/// [`assert_observer`] over one connection's trace.
fn observer_of(t: trace::Trace) -> (usize, usize) {
    assert!(
        t.hs_reads <= trace::KEPT_HS,
        "harness: every read kept: {t:?}"
    );
    let log = &t.hs_log[..t.hs_reads];
    let (mut hs, mut enc) = (0, 0);
    for read in log {
        match read.content_type {
            22 => {
                assert!(
                    !read.server_encrypted,
                    "a ClientHello read after the encrypted write: {log:?}"
                );
                hs += read.n;
            }
            23 => {
                assert!(
                    read.server_encrypted,
                    "a Finished read before the encrypted write: {log:?}"
                );
                enc += read.n;
            }
            _ => {}
        }
    }
    assert!(hs > 0 && enc > 0, "harness: both kinds read: {log:?}");
    assert!(t.accepted > 0, "harness: the server wrote: {t:?}");
    assert_eq!(
        t.observed, t.accepted,
        "the observer was fed exactly the bytes the inner stream accepted: {t:?}"
    );
    assert_eq!(
        t.handoff.map(|h| h.server_encrypted),
        Some(true),
        "the observer saw the encrypted flight: {t:?}"
    );
    (hs, enc)
}

/// V-HS2: the write observer is wired (standard client, `Limits::s3()`): its flag is false at every read of the
/// ClientHello and already true at the first read of the client's Finished; the tracker carries only the Finished.
#[test]
fn held_bytes_v_hs2_the_write_observer_is_wired() {
    let r = run(standard, |_| Limits::s3(), &[small_get()], Client::Plain);
    assert_answered(&r);
    let (_, enc) = assert_observer(&r);
    assert_eq!(
        enc,
        finished_wire(r.suite),
        "the encrypted bytes are the Finished"
    );
}

/// V-HS2 with small socket buffers and a client that reads the server's flight only after 200 ms: answered, and the
/// observer as in the plain run. It aims at partial server writes but cannot force one; it is evidence for MH10p only
/// when the trace shows a partial write, and it says NO DATA for MH10p on stderr when it does not.
#[test]
fn held_bytes_v_hs2_small_buffers_answered_and_observed() {
    let r = run(
        standard,
        |_| Limits::s3(),
        &[small_get()],
        Client::SmallBuffers,
    );
    eprintln!(
        "v_hs2 small buffers: {} server writes, {} partial{}",
        r.trace.writes,
        r.trace.partial_writes,
        if r.trace.partial_writes == 0 {
            ": NO DATA for MH10p (no partial write)"
        } else {
            ""
        }
    );
    assert_answered(&r);
    let (_, enc) = assert_observer(&r);
    assert_eq!(enc, finished_wire(r.suite));
}

/// A test-only cap on the real server stream (XO Q13/Q13b, 5 November 2026): each write forwards at most `cap` bytes
/// of the caller's buffer, a prefix, to the inner stream and returns exactly what the inner stream reports. It caps
/// writes and never frames: no buffering, reordering, synthesis or dropped bytes; reads, flush and shutdown pass
/// straight through. It injects the partial write the kernel produces on its own under backpressure.
struct Capped<S> {
    inner: S,
    cap: usize,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Capped<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Capped<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let k = buf.len().min(self.cap);
        std::pin::Pin::new(&mut self.inner).poll_write(cx, &buf[..k])
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let mut left = self.cap;
        let mut capped = Vec::new();
        for s in bufs {
            if left == 0 {
                break;
            }
            let k = s.len().min(left);
            capped.push(std::io::IoSlice::new(&s[..k]));
            left -= k;
        }
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, &capped)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The application message the Replay-level server writes once its handshake completes.
const CAPPED_MESSAGE: &[u8] = b"capped-writes replay-level message";

/// One Replay-level connection (Q13b): the product `Replay` and tokio-rustls's real acceptor, with #608's `tls.s3`
/// fixture unchanged, over a real loopback stream capped at `cap` bytes per write. `connection` is not involved. The
/// one step copied from it is the prefix read, because `Replay::new` takes the prefix the lb read off the socket
/// (`held_bytes_v_hs2_capped_prefix_read_matches_connection` guards it). Like `connection`, it calls Replay's own
/// `handshake_done` once the handshake completes, so the trace records the handoff (the guard checks that call too).
fn capped_run(cap: usize) -> CappedRun {
    rt().block_on(async {
        let (acc, issuer) = acceptor();
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("harness: bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.expect("harness: accept");
            let mut prefix = [0u8; super::hello::PREFIX_LEN];
            tcp.read_exact(&mut prefix).await.expect("harness: prefix");
            let replay = super::hello::Replay::new(prefix, Capped { inner: tcp, cap });
            let mut s = acc.accept(replay).await.expect("the handshake completes");
            s.get_mut().0.handshake_done();
            s.write_all(CAPPED_MESSAGE).await.expect("server write");
            s.flush().await.expect("server flush");
            s.shutdown().await.expect("server shutdown");
            trace::get()
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        tcp.set_nodelay(true).expect("nodelay");
        let (tls, got, suite) = match TlsConnector::from(standard(&issuer))
            .connect(name(), tcp)
            .await
        {
            Ok(mut c) => {
                let suite = c.get_ref().1.negotiated_cipher_suite().map(|s| s.suite());
                let mut got = Vec::new();
                c.read_to_end(&mut got).await.expect("client read");
                (Ok(()), got, suite)
            }
            Err(e) => (Err(e.to_string()), Vec::new(), None),
        };
        let trace = server.await.expect("server");
        CappedRun {
            tls,
            got,
            suite,
            trace,
        }
    })
}

/// One Replay-level connection's result.
struct CappedRun {
    /// The client's handshake result.
    tls: Result<(), String>,
    /// The bytes the client read to the end.
    got: Vec<u8>,
    suite: Option<rustls::CipherSuite>,
    /// The server's trace.
    trace: trace::Trace,
}

/// V-HS2 at Replay level, forced partial writes (MH10p; XO Q13b): the server's writes are capped at 37 bytes, so its
/// flight is cut every 37 bytes, inside record headers too. The handshake completes and the client reads the server's
/// message (TLS's MAC proves the bytes intact); the observer's flag is false at every ClientHello read and true at the
/// Finished, which is all the tracker carries. Harness health: the cap must force partial writes. Control: uncapped,
/// the same handshake and message, no partial write.
#[test]
fn held_bytes_v_hs2_capped_writes_replay_level() {
    let r = capped_run(37);
    let t = r.trace;
    eprintln!(
        "v_hs2 capped (Replay level): {} server writes, {} partial",
        t.writes, t.partial_writes
    );
    assert!(
        t.partial_writes > 0,
        "NO DATA for MH10p: the cap forced no partial write: {t:?}"
    );
    assert!(
        r.tls.is_ok(),
        "the handshake completed through the cap: {:?}",
        r.tls
    );
    assert_eq!(r.got, CAPPED_MESSAGE, "the server's message, intact");
    let (_, enc) = observer_of(t);
    assert_eq!(
        enc,
        finished_wire(r.suite),
        "the encrypted bytes are the Finished"
    );

    let c = capped_run(usize::MAX);
    assert_eq!(
        c.trace.partial_writes, 0,
        "control: uncapped: {:?}",
        c.trace
    );
    assert!(c.tls.is_ok(), "control: {:?}", c.tls);
    assert_eq!(c.got, CAPPED_MESSAGE, "control: the same message");
    let (_, enc) = observer_of(c.trace);
    assert_eq!(enc, finished_wire(c.suite));
}

/// Drift guard (Q13b): the prefix read `capped_run` copies is the one `connection` performs before it builds the
/// `Replay` (respond.rs).
#[test]
fn held_bytes_v_hs2_capped_prefix_read_matches_connection() {
    let respond = include_str!("respond.rs");
    for step in [
        "let mut prefix = [0u8; PREFIX_LEN];",
        "tcp.read_exact(&mut prefix)",
        "Replay::new(prefix, tcp)",
        "s.get_mut().0.handshake_done();",
    ] {
        assert!(
            respond.contains(step),
            "connection's prefix read changed: {step}"
        );
    }
}

/// V-HS3: the HelloRetryRequest flight (types 22 and 20) does not set the flag. #608's case (viii) configuration
/// (both ClientHellos at the cap, reused unchanged): every ClientHello read sees the flag false, so ClientHello 2's
/// window is reset at the Finished, and the tracker carries the Finished alone into the head phase.
#[test]
fn held_bytes_v_hs3_the_hrr_flight_does_not_set_the_flag() {
    let r = run(
        |i| hrr_config(i, pad_alpn_for(|a| hrr_config(i, a), 16_384)),
        |_| Limits::s3(),
        &[small_get()],
        Client::Plain,
    );
    assert_answered(&r);
    let (hs, enc) = assert_observer(&r);
    // ClientHello 1 at the cap is 16,398 wire bytes; ClientHello 2 (an X25519 share for secp384r1's) is smaller
    assert!(
        hs > 16_398,
        "harness: two ClientHellos (an HRR) were read: {hs}"
    );
    let finished = finished_wire(r.suite);
    assert_eq!(enc, finished);
    assert_eq!(
        r.trace.handoff.map(|h| h.held),
        Some(finished),
        "the Finished alone is carried, never ClientHello 2's window"
    );
}

// ---- the respond tier (no TLS) --------------------------------------------------------------------------------------

/// R1: `head_outcome` maps the held-bytes refusal to `HeadRefused` and any other read error to `NoRequest`.
#[test]
fn head_held_bytes_r1_head_outcome() {
    let e = std::io::Error::other(HandshakeRefused(HelloRefusal::HeadHeldBytes));
    assert_eq!(
        head_outcome(&e),
        Outcome::HeadRefused(HelloRefusal::HeadHeldBytes)
    );
    for other in [
        std::io::Error::other("another error"),
        std::io::ErrorKind::ConnectionReset.into(),
        std::io::ErrorKind::UnexpectedEof.into(),
    ] {
        assert_eq!(head_outcome(&other), Outcome::NoRequest, "{other}");
    }
}

/// Plaintext chunks behind `AsyncBufRead`, counting what `read_head` reports as returned (no TLS).
struct Chunks {
    chunks: std::collections::VecDeque<Vec<u8>>,
    returned: usize,
}

impl Chunks {
    fn of(chunks: &[&[u8]]) -> Chunks {
        Chunks {
            chunks: chunks.iter().map(|c| c.to_vec()).collect(),
            returned: 0,
        }
    }

    fn left(&self) -> usize {
        self.chunks.iter().map(Vec::len).sum()
    }
}

impl tokio::io::AsyncRead for Chunks {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = std::pin::Pin::into_inner(self);
        if let Some(f) = this.chunks.front_mut() {
            let n = f.len().min(buf.remaining());
            buf.put_slice(&f[..n]);
            f.drain(..n);
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncBufRead for Chunks {
    fn poll_fill_buf(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<&[u8]>> {
        let this = std::pin::Pin::into_inner(self);
        while this.chunks.front().is_some_and(Vec::is_empty) {
            this.chunks.pop_front();
        }
        std::task::Poll::Ready(Ok(this.chunks.front().map_or(&[][..], Vec::as_slice)))
    }

    fn consume(self: std::pin::Pin<&mut Self>, amt: usize) {
        if let Some(f) = std::pin::Pin::into_inner(self).chunks.front_mut() {
            f.drain(..amt);
        }
    }
}

impl HeadSource for Chunks {
    fn returned(&mut self, n: usize) {
        self.returned += n;
    }
}

/// R2: `read_head` reports as returned exactly the bytes it copied, and Complete (a marker straddling two chunks,
/// bytes after it left unread), Capped (a chunk larger than the buffer, only the buffer's share taken) and Eof are
/// unchanged.
#[test]
fn head_held_bytes_r2_read_head_reports_what_it_copied() {
    rt().block_on(async {
        let mut r = Chunks::of(&[b"GET / HTTP/1.1\r\nHost: a\r", b"\n\r\n", b"next"]);
        let mut buf = vec![0u8; HEAD_MAX];
        let (h, n) = read_head(&mut r, &mut buf).await.expect("complete");
        assert_eq!((h, n), (Head::Complete, 27));
        assert_eq!(&buf[..n], b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        assert_eq!((r.returned, r.left()), (27, 4));

        let mut r = Chunks::of(&[b"GET / HTTP/1.1\r\nHost: abcdef"]);
        let mut small = [0u8; 10];
        let (h, n) = read_head(&mut r, &mut small).await.expect("capped");
        assert_eq!((h, n), (Head::Capped, 10));
        assert_eq!(&small, b"GET / HTTP");
        assert_eq!((r.returned, r.left()), (10, 18));

        let mut r = Chunks::of(&[b"GET /"]);
        let (h, n) = read_head(&mut r, &mut buf).await.expect("eof");
        assert_eq!((h, n), (Head::Eof, 5));
        assert_eq!(r.returned, 5);
    });
}

// ---- the bound's sources --------------------------------------------------------------------------------------------

/// The bound reaches `Replay` from `Limits::s3()`: 28,672 = 32,768 − 4,096 (the receive buffer's 32 KiB class less
/// rustls's read size), as literals.
#[test]
fn head_held_bytes_the_s3_limits_bound_is_28_672() {
    assert_eq!(Limits::s3().held_below, 28_672);
    assert_eq!(held::RUSTLS_READ_SIZE, 4_096);
    assert_eq!(held::RUSTLS_RECEIVE_CLASS, 32_768);
}

/// The held-bytes bound rests on rustls 0.23.46 and tokio-rustls 0.26.6 source facts (SEAM-07 §3.3, 0.5) and on std's
/// `Vec` growth at the pinned toolchain. Any change to the three pins fails here until they are re-read. The
/// handshake-phase reset also rests on two `tls.s3` settings, asserted on the real configuration: no 0.5-RTT data
/// (`send_half_rtt_data`, so the server's whole flight is written before rustls reads again) and no early data
/// (`max_early_data_size`).
#[test]
fn held_bytes_bound_holds_for_these_rustls_versions() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).expect("harness: Cargo.lock");
    let versions = |name: &str| -> Vec<String> {
        lock.split("[[package]]")
            .filter_map(|p| {
                let mut lines = p.lines().map(str::trim).filter(|l| !l.is_empty());
                (lines.next()? == format!("name = \"{name}\""))
                    .then(|| lines.next())
                    .flatten()
                    .map(str::to_owned)
            })
            .collect()
    };
    assert_eq!(versions("rustls"), ["version = \"0.23.46\""]);
    assert_eq!(versions("tokio-rustls"), ["version = \"0.26.6\""]);
    let toolchain =
        std::fs::read_to_string(root.join("rust-toolchain.toml")).expect("harness: toolchain");
    assert!(
        toolchain
            .lines()
            .any(|l| l.replace(' ', "") == "channel=\"1.98.1\""),
        "{toolchain}"
    );
    let (cfg, _) = s3_config();
    assert!(!cfg.send_half_rtt_data, "F9: tls.s3 sends no 0.5-RTT data");
    assert_eq!(
        cfg.max_early_data_size, 0,
        "F11: tls.s3 accepts no early data"
    );
}

/// The second source of the bound: SEAM-07 §3.3's row (0.5), read from the seam document as `serve::tests` reads
/// rows. An edit to the constant or its derivation fails the literals above; an edit to the row alone fails here.
#[test]
fn head_held_bytes_the_bound_is_the_seam_07_row() {
    let r = row(
        &seam07(),
        "rustls receive-buffer use before the SigV4 verdict (handshake and head read)",
    );
    let below: usize = r[1]
        .strip_prefix("< ")
        .and_then(|v| v.split_once(' '))
        .map(|(n, _)| n.replace(',', ""))
        .expect("harness: the value is \"< N (...)\"")
        .parse()
        .expect("harness: the value is a number");
    assert_eq!(below, held::HELD_BELOW);
    assert_eq!(below, Limits::s3().held_below);
    assert_eq!(r[2], "bytes");
    assert!(
        r[3].contains("TCP RST")
            && r[3].contains("`handshake_bytes`")
            && r[3].contains("`head_held_bytes`"),
        "{r:?}"
    );
    assert!(r[3].contains("no error code"), "{r:?}");
}
