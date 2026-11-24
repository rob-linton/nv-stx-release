//! The `lb.s3` listener (WP-D0-16 P5-3d-0), both halves, against real rustls handshakes on loopback. The server side is
//! the module's own `connection`, over nv-stx-net's `tls.s3` configuration with a test `CertResolver` (so every case
//! holds in every environment, an unmapped user namespace included; the binary's bed resolver is exercised by
//! `tests/lb_ready.rs`). The client is rustls on aws-lc-rs that trusts only the fixture chain's issuer and checks the
//! server name: an independent WebPKI check of what the lb serves. The 503's oracles are the SEAM-07 seam document and
//! the SEAM-20 registry, not this module.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    reason = "tests; stderr carries the measured pre-auth peaks for the run log"
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_errors::{ErrorKind, dep, registry};
use nv_stx_net::plane::{IfName, ListenerOverride, NetworkPlane, PlaneBinding};
use nv_stx_net::registry::{ListenerTransport, PreAuthClass};
use nv_stx_net::tls::{CertResolver, ServerIdentity, TlsPolicyId, server_config};
use nv_stx_types::DomainError;
use nv_stx_types::id::{IdEntropy, NodeId, RequestId};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::gate::{Gate, Limits, Refusal, SourceKey};
use super::respond::{
    Entropy, HEAD_MAX, HEADER_BLOCK_MAX, Outcome, REQUEST_LINE_MAX, S3_CODE, STATUS_LINE,
    connection, error_document, render,
};
use super::*;
use crate::admission::fixtures::{self, MemStore};
use crate::config::{IdentityFiles, Topology};
use nv_stx_identity::cert::{IssueTime, MgmtSan, issue_mgmt_chain};
use nv_stx_identity::keystore::ServiceKeyStore as _;

/// The counting allocator (SEAM-01 CT-WS-56) for this test binary only, as nv-stx-storage's tests install it; the
/// release binary never links it. It measures the connection's requested peak (`a_connection_stays_under_...`).
#[global_allocator]
static ALLOC: nv_stx_alloc_count::CountingAlloc = nv_stx_alloc_count::CountingAlloc;

/// The SNI name in the fixture leaf's SAN (`fixtures::service_id`).
pub(crate) const NAME: &str = "lb.bed.invalid";

pub(super) fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("harness: a tokio runtime")
}

pub(super) fn now_s() -> u64 {
    crate::admission::system_now_ms().expect("harness: clock") / 1000
}

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvlb-serve-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("scratch");
    d
}

/// The fixture identity as DER: the chain `[leaf, issuer]` and the key.
struct Id {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    chain_pem: String,
}

fn id() -> Id {
    let s = fixtures::service_id(now_s());
    let chain = CertificateDer::pem_slice_iter(s.chain_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("chain");
    let key = PrivateKeyDer::from_pem_slice(s.key_pem.as_bytes()).expect("key");
    Id {
        chain,
        key,
        chain_pem: s.chain_pem,
    }
}

/// A resolver for [`NAME`] alone (the bed resolver's lookup rule, without its file checks).
#[derive(Debug)]
struct One(Arc<CertifiedKey>);
impl CertResolver for One {
    fn resolve(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        (sni == NAME).then(|| Arc::clone(&self.0))
    }
}

/// nv-stx-net's `tls.s3` configuration over [`One`], and the issuer the client trusts.
pub(crate) fn acceptor() -> (TlsAcceptor, CertificateDer<'static>) {
    let id = id();
    let key = rustls::crypto::aws_lc_rs::default_provider()
        .key_provider
        .load_private_key(id.key)
        .expect("key");
    let issuer = id.chain[1].clone();
    let ck = Arc::new(CertifiedKey::new(id.chain, key));
    let cfg = server_config(
        TlsPolicyId::S3,
        ServerIdentity::Endpoints(Arc::new(One(ck))),
    )
    .expect("tls.s3");
    (TlsAcceptor::from(Arc::new(cfg)), issuer)
}

pub(crate) fn connector(issuer: &CertificateDer<'static>) -> TlsConnector {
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
    TlsConnector::from(Arc::new(c))
}

/// Serves one connection with `connection` under `limits`, drawing ids from the lb's own [`Entropy`]; returns the
/// address and the outcome's handle.
async fn serve_one(
    limits: Limits,
    acceptor: TlsAcceptor,
) -> (SocketAddr, tokio::task::JoinHandle<(Outcome, Duration)>) {
    serve_one_with(limits, acceptor, Entropy::new()).await
}

/// [`serve_one`] with the given entropy source.
async fn serve_one_with<E: IdEntropy + Send + 'static>(
    limits: Limits,
    acceptor: TlsAcceptor,
    entropy: E,
) -> (SocketAddr, tokio::task::JoinHandle<(Outcome, Duration)>) {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("harness: bind");
    let addr = l.local_addr().expect("addr");
    let h = tokio::spawn(async move {
        let (tcp, peer) = l.accept().await.expect("harness: accept");
        let gate = Gate::new(limits);
        let permit = gate.admit(peer.ip()).expect("admitted");
        let t = Instant::now();
        let o = connection(tcp, acceptor, gate, limits, permit, entropy).await;
        (o, t.elapsed())
    });
    (addr, h)
}

/// A source that fails, as an unavailable CSPRNG would.
struct Broken;
impl IdEntropy for Broken {
    fn fill(&mut self, _: &mut [u8; 16]) -> Result<(), DomainError> {
        Err(DomainError::InvalidId)
    }
}

/// A source that returns only zeros, which is never an id (SEAM-02 INV-DM-24).
struct Zeros;
impl IdEntropy for Zeros {
    fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> {
        *out = [0; 16];
        Ok(())
    }
}

/// A fresh id from the lb's own minter, as `connection` draws it.
fn mint() -> RequestId {
    nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Lb, nv_stx_types::id::RequestKind>(
        &mut Entropy::new(),
    )
    .expect("harness: a RequestId")
}

/// The request id a 503 carries, checked against SEAM-07 INV-S3-40 and §3.22 (0.4) on its bytes alone: exactly one
/// `x-amz-request-id` header whose text parses back as a SEAM-02 `RequestId` in its canonical `rq_` spelling; no
/// `x-amz-id-2`; and, with a body, exactly one `<RequestId>` holding the same text and an empty `<HostId/>`.
fn assert_minted(response: &[u8]) -> RequestId {
    let text = String::from_utf8(response.to_vec()).expect("ascii");
    let (head, body) = text.split_once("\r\n\r\n").expect("a head");
    let values: Vec<&str> = head
        .lines()
        .filter_map(|l| l.split_once(": "))
        .filter(|(n, _)| n.eq_ignore_ascii_case("x-amz-request-id"))
        .map(|(_, v)| v)
        .collect();
    assert_eq!(values.len(), 1, "one x-amz-request-id header: {head}");
    let header = values[0];
    let id: RequestId = header.parse().expect("the header parses as a RequestId");
    assert!(header.starts_with("rq_") && header.len() == 29, "{header}");
    assert_eq!(id.to_string(), header, "the canonical spelling");
    assert!(
        !head.to_ascii_lowercase().contains("x-amz-id-2"),
        "no x-amz-id-2 until the member secret exists: {head}"
    );
    if !body.is_empty() {
        assert_eq!(body.matches("<RequestId").count(), 1, "{body}");
        assert!(
            body.contains(&format!("<RequestId>{header}</RequestId>")),
            "<RequestId> equals the header: {body}"
        );
        assert_eq!(body.matches("<HostId").count(), 1, "{body}");
        assert!(body.contains("<HostId/>"), "an empty HostId: {body}");
    }
    id
}

fn short(handshake_ms: u64, head_ms: u64) -> Limits {
    Limits {
        handshake: Duration::from_millis(handshake_ms),
        head: Duration::from_millis(head_ms),
        ..Limits::s3()
    }
}

pub(crate) fn name() -> ServerName<'static> {
    ServerName::try_from(NAME).expect("name")
}

/// The rustls error under a tokio-rustls handshake error.
fn tls_error(e: &std::io::Error) -> Option<rustls::Error> {
    e.get_ref()
        .and_then(|i| i.downcast_ref::<rustls::Error>())
        .cloned()
}

// ---- the 503 ----------------------------------------------------------------------------------------------------

/// The SEAM-07 §3.23 row the 503 renders: read from the seam document (an oracle this module did not write).
pub(super) fn seam07() -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../PLANS/architecture/seams/SEAM-07-s3-api.md"),
    )
    .expect("harness: SEAM-07")
}

/// The cells of the first table row of `doc` whose first cell is `first`.
pub(super) fn row(doc: &str, first: &str) -> Vec<String> {
    let line = doc
        .lines()
        .find(|l| l.starts_with(&format!("| {first} |")))
        .unwrap_or_else(|| panic!("harness: no row {first}"));
    line.trim_matches('|')
        .split(" | ")
        .map(|c| c.trim().to_owned())
        .collect()
}

// ---- pre-authentication memory (SEAM-07 §3.3) -------------------------------------------------------------------

/// A SEAM-07 §3.3 limits row's value in bytes, read from the seam (an oracle this module did not write).
fn preauth_row(first: &str) -> u64 {
    let r = row(&seam07(), first);
    let n = r[1]
        .replace(',', "")
        .parse::<u64>()
        .expect("harness: the value is a number");
    match r[2].as_str() {
        "KiB" => n * 1024,
        "bytes" => n,
        u => panic!("harness: unit {u} in {r:?}"),
    }
}

/// Serves one connection with `connection` on this thread, inside `nv_stx_alloc_count::count`, while `client` runs
/// on its own thread. Everything allocated before the scope (the runtime, the listener, the accepted socket, the gate,
/// the entropy source and the task set) is built first and kept alive past it, so only the connection's own requests
/// count: rustls's server state, the head buffer, the response and the drain. The connection is spawned into a
/// `JoinSet` as `serve::run` spawns it, so its task allocation (the future's state) counts as the lb's.
fn measured<R: Send + 'static>(
    acc: TlsAcceptor,
    client: impl FnOnce(SocketAddr) -> R + Send + 'static,
) -> (Outcome, nv_stx_alloc_count::AllocStats, R) {
    let rt = rt();
    let limits = Limits::s3();
    let l = rt
        .block_on(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
        .expect("harness: bind");
    let addr = l.local_addr().expect("addr");
    let c = std::thread::spawn(move || client(addr));
    let (tcp, peer) = rt.block_on(l.accept()).expect("harness: accept");
    let gate = Gate::new(limits);
    let permit = gate.admit(peer.ip()).expect("admitted");
    let entropy = Entropy::new();
    let g = Arc::clone(&gate);
    let mut tasks = JoinSet::new();
    let (o, stats) = nv_stx_alloc_count::count(|| {
        rt.block_on(async {
            tasks.spawn(connection(tcp, acc, g, limits, permit, entropy));
            tasks.join_next().await
        })
    });
    let o = o
        .expect("harness: one task")
        .expect("harness: the task ran");
    let r = c.join().expect("harness: the client thread");
    drop((tasks, gate, l, rt));
    (o, stats, r)
}

/// A TLS 1.3 client configuration trusting `issuer`, offering `alpn`, with X25519MLKEM768 first and X25519 second,
/// as a post-quantum client sends them: a key share for each. The workspace builds rustls without
/// `prefer-post-quantum`, so its default list starts with X25519 and would send no hybrid share.
pub(super) fn client_config(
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
pub(super) fn client_hello_len(cfg: &Arc<rustls::ClientConfig>) -> u32 {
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
pub(super) fn padded_alpn(issuer: &CertificateDer<'static>, target: u32) -> Vec<Vec<u8>> {
    pad_alpn_for(|a| client_config(issuer, a), target)
}

pub(super) fn pad_alpn_for(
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

/// A TLS client (on its own runtime) with `cfg` that sends `request`, reads to the end and returns the response with
/// the negotiated key-exchange group.
fn group_client(
    cfg: Arc<rustls::ClientConfig>,
    request: Vec<u8>,
) -> impl FnOnce(SocketAddr) -> (Vec<u8>, Option<rustls::NamedGroup>) + Send + 'static {
    move |addr| {
        rt().block_on(async move {
            let tcp = TcpStream::connect(addr).await.expect("connect");
            let mut c = TlsConnector::from(cfg)
                .connect(name(), tcp)
                .await
                .expect("tls");
            let group = c
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name());
            c.write_all(&request).await.expect("request");
            c.flush().await.expect("flush");
            let mut got = Vec::new();
            let _ = c.read_to_end(&mut got).await;
            (got, group)
        })
    }
}

/// A raw client that sends a ClientHello declaring `declared` bytes as plaintext handshake records of at most 16 KiB,
/// then reads to the end.
fn raw_hello(declared: u32) -> impl FnOnce(SocketAddr) + Send + 'static {
    move |addr| {
        use std::io::{Read as _, Write as _};
        let mut t = std::net::TcpStream::connect(addr).expect("connect");
        let [_, a, b, c] = declared.to_be_bytes();
        let mut msg = vec![0x01, a, b, c];
        msg.resize(4 + declared as usize, 0x41);
        for chunk in msg.chunks(16 * 1024) {
            let len = u16::try_from(chunk.len()).expect("a record length");
            let mut record = vec![22u8, 0x03, 0x01];
            record.extend_from_slice(&len.to_be_bytes());
            record.extend_from_slice(chunk);
            if t.write_all(&record).is_err() {
                break;
            }
        }
        let mut sink = Vec::new();
        let _ = t.read_to_end(&mut sink);
    }
}

/// A TLS 1.3 client configuration whose first ClientHello draws a HelloRetryRequest from `tls.s3`: its one key share
/// is for secp384r1, which `tls.s3` does not offer, and X25519 is in its supported groups. rustls answers the HRR
/// with a second ClientHello carrying an X25519 share.
pub(super) fn hrr_config(
    issuer: &CertificateDer<'static>,
    alpn: Vec<Vec<u8>>,
) -> Arc<rustls::ClientConfig> {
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

/// A HelloRetryRequest from the server, RFC 8446 §4.1.3: a ServerHello record (handshake type 2 at offset 5) whose
/// random (offset 11) is the HRR value.
fn is_hrr(record: &[u8]) -> bool {
    const HRR_RANDOM: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];
    record.get(5) == Some(&2) && record.get(11..43) == Some(&HRR_RANDOM[..])
}

/// Case (vii): a raw client sends rustls's first ClientHello from [`hrr_config`], reads the HelloRetryRequest, then
/// sends a second "ClientHello" declaring `declared` bytes as plaintext records of at most 16 KiB, which no check of
/// the first record sees. Returns the server's first record and the bytes of the second message it got onto the
/// wire.
fn hrr_then_hello(
    issuer: CertificateDer<'static>,
    declared: u32,
) -> impl FnOnce(SocketAddr) -> (Vec<u8>, usize) + Send + 'static {
    move |addr| {
        use std::io::{Read as _, Write as _};
        let cfg = hrr_config(&issuer, vec![b"http/1.1".to_vec()]);
        let mut c = rustls::ClientConnection::new(cfg, name()).expect("client");
        let mut first = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut first).expect("hello");
        }
        let mut t = std::net::TcpStream::connect(addr).expect("connect");
        t.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        t.write_all(&first).expect("first hello");
        // the HRR is a ServerHello record; read its header and body
        let mut hdr = [0u8; 5];
        let mut server = Vec::new();
        if t.read_exact(&mut hdr).is_ok() {
            let mut body = vec![0u8; usize::from(u16::from_be_bytes([hdr[3], hdr[4]]))];
            if t.read_exact(&mut body).is_ok() {
                server.extend_from_slice(&hdr);
                server.extend_from_slice(&body);
            }
        }
        let [_, a, b, cc] = declared.to_be_bytes();
        let mut msg = vec![0x01, a, b, cc];
        msg.resize(4 + declared as usize, 0x41);
        let mut sent = 0;
        for chunk in msg.chunks(16 * 1024) {
            let len = u16::try_from(chunk.len()).expect("a record length");
            let mut record = vec![22u8, 0x03, 0x03];
            record.extend_from_slice(&len.to_be_bytes());
            record.extend_from_slice(chunk);
            if t.write_all(&record).is_err() {
                break;
            }
            sent += chunk.len();
        }
        let mut sink = Vec::new();
        let _ = t.read_to_end(&mut sink);
        (server, sent)
    }
}

/// What a [`framed_client`] put on the wire before its request, flight by flight.
#[derive(Clone, Copy, Debug, Default)]
struct Wire {
    /// Every byte before the second ClientHello's flight.
    before_ch2: usize,
    /// The second ClientHello's handshake bytes (header included).
    ch2: usize,
    /// The second ClientHello's flight's other records (a ChangeCipherSpec), whole.
    ch2_other: usize,
    /// Every byte after that flight and before the request (the client Finished, and a CCS if sent there).
    after_ch2: usize,
}

impl Wire {
    /// The client's bytes before the handshake completes, as the server counts them, with the second ClientHello
    /// in `fragments` records (or as rustls framed it, `None`).
    fn total(&self, fragments: Option<usize>) -> usize {
        let records = fragments.unwrap_or_else(|| self.ch2.div_ceil(16_384));
        self.before_ch2 + self.ch2 + 5 * records + self.ch2_other + self.after_ch2
    }
}

/// A sans-IO rustls client with `cfg` over a blocking socket, on its own thread. It re-frames its second
/// ClientHello (the answer to the HRR) into `ch2_fragments` plaintext records when asked, so the client's
/// handshake bytes can be set to within a record header of the budget; and it writes its client Finished and
/// `request` in ONE write, a request pipelined right after the Finished. Returns the plaintext response and the
/// handshake bytes it sent.
fn framed_client(
    cfg: Arc<rustls::ClientConfig>,
    request: Vec<u8>,
    ch2_fragments: Option<usize>,
) -> impl FnOnce(SocketAddr) -> (Vec<u8>, Wire) + Send + 'static {
    move |addr| {
        use std::io::{Read as _, Write as _};
        let mut c = rustls::ClientConnection::new(cfg, name()).expect("client");
        let mut t = std::net::TcpStream::connect(addr).expect("connect");
        t.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let mut wire = Wire::default();
        let mut hellos = 0;
        let mut request = Some(request);
        let mut plain = Vec::new();
        let mut inbuf = vec![0u8; 64 * 1024];
        loop {
            let mut out = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut out).expect("harness: write_tls");
            }
            let mut flight = Vec::new();
            // split the flight into its records: the plaintext handshake bodies joined, the others kept whole
            let mut hs = Vec::new();
            let mut other = Vec::new();
            let mut rest = out.as_slice();
            while let Some((h, tail)) = rest.split_at_checked(5) {
                let len = usize::from(u16::from_be_bytes([h[3], h[4]]));
                let (body, tail) = tail.split_at(len);
                if h[0] == 22 {
                    hs.extend_from_slice(body);
                } else {
                    other.extend_from_slice(h);
                    other.extend_from_slice(body);
                }
                rest = tail;
            }
            if !hs.is_empty() && hellos < 2 {
                hellos += 1;
                if hellos == 1 {
                    flight = out.clone();
                    wire.before_ch2 += out.len();
                } else {
                    wire.ch2 = hs.len();
                    wire.ch2_other = other.len();
                    let n = ch2_fragments.unwrap_or_else(|| hs.len().div_ceil(16_384));
                    // exactly n fragments, the first `extra` one byte longer
                    let (base, extra) = (hs.len() / n, hs.len() % n);
                    assert!(
                        base >= 4,
                        "harness: fragments keep the handshake header whole"
                    );
                    flight.extend_from_slice(&other);
                    let mut at = 0;
                    for i in 0..n {
                        let len = base + usize::from(i < extra);
                        flight.extend_from_slice(&[22, 0x03, 0x03]);
                        flight.extend_from_slice(&u16::try_from(len).expect("len").to_be_bytes());
                        flight.extend_from_slice(&hs[at..at + len]);
                        at += len;
                    }
                    assert_eq!(at, hs.len(), "harness: {n} fragments");
                }
            } else if !out.is_empty() {
                if hellos == 2 {
                    wire.after_ch2 += out.len();
                } else {
                    wire.before_ch2 += out.len();
                }
                flight = out;
            }
            // the Finished is queued: pipeline the request into the same write
            if !c.is_handshaking()
                && let Some(r) = request.take()
            {
                c.writer().write_all(&r).expect("harness: plaintext");
                while c.wants_write() {
                    c.write_tls(&mut flight).expect("harness: write_tls");
                }
            }
            if !flight.is_empty() && t.write_all(&flight).is_err() {
                break;
            }
            let n = match t.read(&mut inbuf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let mut got = inbuf.get(..n).unwrap_or_default();
            while !got.is_empty() {
                if c.read_tls(&mut got).is_err() {
                    break;
                }
            }
            if c.process_new_packets().is_err() {
                break;
            }
            let _ = c.reader().read_to_end(&mut plain);
        }
        (plain, wire)
    }
}

/// SEAM-07 §3.3 "Client bytes before the handshake completes" (nv-stx's ruling of 5 November 2026, conditions 2 and
/// 3), at the edge, with a request pipelined into the same write as the client Finished:
/// - PRESERVE: a legitimate HRR handshake, both ClientHellos at the cap, whose second ClientHello is re-framed so
///   the client's handshake bytes sit within one record header (5 bytes) of the budget, is answered with the 503. So
///   is the same handshake as rustls frames it. A budget that is too small, or that is still open when the request
///   arrives, refuses them.
/// - DENY: one record more (5 bytes, over the budget) is refused with `handshake_bytes`, no alert, no code.
#[test]
fn the_handshake_budget_holds_at_its_edge_with_a_pipelined_request() {
    let budget = super::hello::HANDSHAKE_BYTES_MAX;
    let get = b"GET /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\n\r\n".to_vec();
    let (acc, issuer) = acceptor();
    let alpn = pad_alpn_for(|a| hrr_config(&issuer, a), super::hello::CLIENT_HELLO_MAX);
    let cfg = hrr_config(&issuer, alpn.clone());
    assert_eq!(
        client_hello_len(&cfg),
        super::hello::CLIENT_HELLO_MAX,
        "harness: the first ClientHello is at the cap"
    );
    // as rustls frames it, which also measures the flights
    let (o, _, (got, wire)) = measured(acc.clone(), framed_client(cfg, get.clone(), None));
    let id = assert_minted(&got);
    assert!(
        matches!(o, Outcome::Answered { request_id, .. } if request_id == id),
        "{o:?}"
    );
    let fixed = wire.total(Some(0));
    let edge = (budget - fixed) / 5;
    let slack = budget - wire.total(Some(edge));
    eprintln!(
        "handshake budget edge: {wire:?}; framed by rustls {} bytes; {edge} fragments leave {slack} of {budget}",
        wire.total(None)
    );
    // the second ClientHello carries the same padding with a smaller (X25519) share: within 128 bytes of the cap
    assert!(
        wire.ch2 + 128 >= super::hello::CLIENT_HELLO_MAX as usize,
        "harness: the second ClientHello is near the cap: {wire:?}"
    );
    assert!(slack < 5, "harness: within one record header: {slack}");
    for (fragments, answered) in [(edge, true), (edge + 1, false)] {
        // a fresh configuration, so no session ticket of an earlier run makes the first ClientHello resume (its
        // PSK extension would take it over the cap)
        let cfg = hrr_config(&issuer, alpn.clone());
        let (o, _, (got, w)) = measured(
            acc.clone(),
            framed_client(cfg, get.clone(), Some(fragments)),
        );
        let sent = w.total(Some(fragments));
        eprintln!(
            "handshake budget edge, {fragments} fragments: {sent} bytes, {} response bytes, {o:?}",
            got.len()
        );
        if answered {
            assert!(sent <= budget, "{sent}");
            let id = assert_minted(&got);
            assert!(
                matches!(o, Outcome::Answered { request_id, .. } if request_id == id),
                "{fragments}: {o:?}"
            );
        } else {
            assert!(sent > budget, "{sent}");
            assert_eq!(
                o,
                Outcome::HelloRefused(super::hello::HelloRefusal::HandshakeBytes),
                "{fragments}"
            );
            assert!(got.is_empty(), "no response");
            assert_eq!(o.code(), None);
            assert_eq!(o.name(), "refused_client_hello");
        }
    }
}

/// SEAM-07 §3.3 (0.4): the pre-authentication memory of one connection, split by owner, and the ClientHello cap.
///
/// The measure is the Rust heap's requested bytes on the connection's thread, from accept to the response (SEAM-01
/// CT-WS-56 `peak_bytes`, an upper bound on requested bytes). The TLS stack's share is everything allocated inside
/// `hello::TlsSide`, which every call into rustls goes through (`nv_stx_alloc_count::attribute`, SEAM-01 0.59). The
/// lb's share is the rest. A split counts only if no attributed block outlived the connection or crossed sides;
/// otherwise the test stops as NO DATA. aws-lc's own C heap and the kernel's socket buffers are not in the measure.
///
/// - PRESERVE, answered with the 503 over X25519MLKEM768, each share under its row:
///   - (i) a head of exactly `HEAD_MAX` bytes;
///   - (ii) a PUT head with 64 KiB of unread body (the drain);
///   - (iii) a plain GET;
///   - (vi) a ClientHello of exactly the cap (16,384 declared bytes, ALPN padding).
/// - DENY, refused before rustls with `TooLong`, nothing attributed and the total under the cap:
///   - (iv) a ClientHello declaring 0xfff0 bytes;
///   - (v) one declaring the cap plus one.
/// - Positive controls, so the measure cannot pass against a counter that sees nothing:
///   - (i)'s lb share is at least `HEAD_MAX`;
///   - (vi)'s TLS share is at least the cap, which shows rustls's joined message in the attributed side.
#[test]
fn a_connection_stays_under_the_pre_auth_memory_bounds() {
    let lb = preauth_row("Pre-auth memory per connection, lb-owned");
    let tls = preauth_row("Pre-auth memory per connection, TLS stack");
    let total = preauth_row("Pre-auth memory per connection, total");
    let cap = preauth_row("ClientHello declared length");
    assert_eq!(
        cap,
        u64::from(super::hello::CLIENT_HELLO_MAX),
        "the cap's row and the code"
    );
    let cap32 = super::hello::CLIENT_HELLO_MAX;
    let mut capped = b"GET /".to_vec();
    capped.resize(HEAD_MAX, b'a');
    let mut put =
        b"PUT /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\nContent-Length: 1048576\r\n\r\n"
            .to_vec();
    put.extend(std::iter::repeat_n(0x5Au8, 64 * 1024));
    let get = b"GET /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\n\r\n".to_vec();
    let mut runs = Vec::new();
    for (case, request, is_capped, padded) in [
        ("i capped head", capped, true, false),
        ("ii unread body", put, false, false),
        ("iii plain GET", get.clone(), false, false),
        ("vi ClientHello at the cap", get, false, true),
    ] {
        let (acc, issuer) = acceptor();
        let alpn = if padded {
            padded_alpn(&issuer, cap32)
        } else {
            vec![b"http/1.1".to_vec()]
        };
        let cfg = client_config(&issuer, alpn);
        if padded {
            assert_eq!(
                client_hello_len(&cfg),
                cap32,
                "harness: the padded ClientHello"
            );
        }
        let (o, s, (got, group)) = measured(acc, group_client(cfg, request));
        runs.push((case, is_capped, padded, o, s, got, group));
    }
    // (viii) a legitimate HelloRetryRequest handshake, both ClientHellos at the cap, answered over X25519
    let (acc, issuer) = acceptor();
    let hrr_cfg = hrr_config(&issuer, pad_alpn_for(|a| hrr_config(&issuer, a), cap32));
    assert_eq!(client_hello_len(&hrr_cfg), cap32, "harness: (viii)");
    let (o, s, (got, group)) = measured(
        acc,
        group_client(
            hrr_cfg,
            b"GET /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\n\r\n".to_vec(),
        ),
    );
    let hrr_run = ("viii HRR, both ClientHellos at the cap", o, s, got, group);
    let mut refused = Vec::new();
    for (case, declared) in [("iv 0xfff0 ClientHello", 0xfff0), ("v cap + 1", cap32 + 1)] {
        let (acc, _) = acceptor();
        let (o, s, ()) = measured(acc, raw_hello(declared));
        refused.push((case, o, s));
    }
    // (vii) a HelloRetryRequest, then a second ClientHello declaring 0xfff0, which the first record's check never
    // sees: the handshake-phase budget stops it
    let (acc, issuer) = acceptor();
    let (vii_o, vii_s, (server, vii_sent)) = measured(acc, hrr_then_hello(issuer, 0xfff0));
    // every figure first, then the verdicts
    for (case, _, _, o, s, _, group) in &runs {
        eprintln!(
            "pre-auth ({case}): lb {} of {lb}, tls {} of {tls}, total {} of {total} ({o:?}, {group:?}, {s:?})",
            s.other_peak_bytes, s.attributed_peak_bytes, s.peak_bytes
        );
    }
    for (case, o, s) in &refused {
        eprintln!("pre-auth ({case}): total {} ({o:?}, {s:?})", s.peak_bytes);
    }
    {
        let (case, o, s, _, group) = &hrr_run;
        eprintln!(
            "pre-auth ({case}): lb {} of {lb}, tls {} of {tls}, total {} of {total} ({o:?}, {group:?}, {s:?})",
            s.other_peak_bytes, s.attributed_peak_bytes, s.peak_bytes
        );
    }
    eprintln!(
        "pre-auth (vii HRR then a 0xfff0 ClientHello): lb {} of {lb}, tls {} of {tls}, total {} of {total}, {vii_sent} \
         bytes of it on the wire ({vii_o:?}, {vii_s:?})",
        vii_s.other_peak_bytes, vii_s.attributed_peak_bytes, vii_s.peak_bytes
    );
    // (viii): answered, every share under its row
    {
        let (case, o, s, got, group) = hrr_run;
        assert!(
            s.attributed_live_bytes == 0 && s.attribution_underflows == 0,
            "NO DATA: the {case} split is not exact: {s:?}"
        );
        let id = assert_minted(&got);
        assert!(
            matches!(o, Outcome::Answered { request_id, .. } if request_id == id),
            "{case}: {o:?}"
        );
        assert_eq!(
            group,
            Some(rustls::NamedGroup::X25519),
            "{case}: the retried group"
        );
        assert!(s.other_peak_bytes < lb, "{case} lb-owned: {s:?}");
        assert!(s.attributed_peak_bytes < tls, "{case} TLS stack: {s:?}");
        assert!(s.peak_bytes < total, "{case} total: {s:?}");
        assert!(
            s.attributed_peak_bytes >= cap,
            "positive control, {case}: {s:?}"
        );
    }
    // (vii): refused by the budget with no alert and no code, the TLS share under its row
    assert!(
        vii_s.attributed_live_bytes == 0 && vii_s.attribution_underflows == 0,
        "NO DATA: the (vii) split is not exact: {vii_s:?}"
    );
    assert!(is_hrr(&server), "harness: (vii) drew a HelloRetryRequest");
    // the per-message bound (A′) refuses it on its handshake header, in the read after the record that carries it
    assert_eq!(
        vii_o,
        Outcome::HelloRefused(super::hello::HelloRefusal::TooLong)
    );
    assert_eq!(vii_o.code(), None);
    assert!(
        vii_s.attributed_peak_bytes < tls,
        "(vii) TLS stack: {vii_s:?}"
    );
    assert!(vii_s.peak_bytes < total, "(vii) total: {vii_s:?}");
    assert!(
        vii_s.attributed_peak_bytes >= cap,
        "positive control, rustls ran and held the second ClientHello's first record: {vii_s:?}"
    );
    for (case, is_capped, padded, o, s, got, group) in runs {
        assert!(
            s.attributed_live_bytes == 0 && s.attribution_underflows == 0,
            "NO DATA: the {case} split is not exact: {s:?}"
        );
        let id = assert_minted(&got);
        assert_eq!(
            o,
            Outcome::Answered {
                head_only: false,
                capped: is_capped,
                request_id: id
            },
            "{case}"
        );
        assert_eq!(group, Some(rustls::NamedGroup::X25519MLKEM768), "{case}");
        assert!(s.other_peak_bytes < lb, "{case} lb-owned: {s:?}");
        assert!(s.attributed_peak_bytes < tls, "{case} TLS stack: {s:?}");
        assert!(s.peak_bytes < total, "{case} total: {s:?}");
        if is_capped {
            assert!(
                s.other_peak_bytes >= HEAD_MAX as u64,
                "positive control, the head buffer is on the lb's side: {s:?}"
            );
        }
        if padded {
            assert!(
                s.attributed_peak_bytes >= cap,
                "positive control, rustls's joined ClientHello is on the TLS side: {s:?}"
            );
        }
    }
    for (case, o, s) in refused {
        assert_eq!(
            o,
            Outcome::HelloRefused(super::hello::HelloRefusal::TooLong),
            "{case}"
        );
        assert_eq!(
            s.attributed_peak_bytes, 0,
            "{case}: rustls never ran: {s:?}"
        );
        assert!(
            s.peak_bytes < cap,
            "{case}: nothing near the message was held: {s:?}"
        );
        // a protocol limit, not a budget: logged under its reason (counted once the SEAM-18 metric exists), with no
        // error code (SEAM-07 §3.3)
        assert_eq!(o.code(), None, "{case}");
        assert_eq!(o.name(), "refused_client_hello");
        assert_eq!(
            super::hello::HelloRefusal::TooLong.label(),
            "client_hello_too_long"
        );
    }
}

/// SEAM-07 §3.3 "Pre-auth memory per connection, lb-owned": rustls's connection state is boxed on the TLS side
/// (`hello::TlsSide`), never inline in the lb's connection future. DENY: a future that held a `ServerConnection`
/// inline would be at least its size. PRESERVE: the future still holds the head-read and response state it needs,
/// so it is not empty. The sizes are printed for the run log (debug and release layouts differ).
#[test]
fn the_connection_future_holds_no_rustls_state_inline() {
    let rt = rt();
    let (tcp, peer, _client) = rt.block_on(async {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("harness: bind");
        let addr = l.local_addr().expect("addr");
        let client = TcpStream::connect(addr).await.expect("harness: connect");
        let (tcp, peer) = l.accept().await.expect("harness: accept");
        (tcp, peer, client)
    });
    let limits = Limits::s3();
    let gate = Gate::new(limits);
    let permit = gate.admit(peer.ip()).expect("admitted");
    let (acc, _) = acceptor();
    let f = connection(tcp, acc, Arc::clone(&gate), limits, permit, Entropy::new());
    let future = std::mem::size_of_val(&f);
    let inline = std::mem::size_of::<rustls::ServerConnection>();
    eprintln!(
        "connection future: {future} bytes; rustls::ServerConnection: {inline} bytes (debug_assertions = {})",
        cfg!(debug_assertions)
    );
    assert!(future < inline, "rustls state is inline in the lb's future");
    assert!(future > 0);
    drop(f);
}

#[test]
fn the_503_follows_the_seam_07_row_and_the_registry() {
    // Oracle 1: SEAM-07 §3.23 maps the availability kind `not_ready` to `ServiceUnavailable` 503.
    let r = row(&seam07(), "`ServiceUnavailable`");
    assert_eq!(r[1], "503");
    assert!(r[3].contains("`not_ready`"), "{r:?}");
    assert_eq!(S3_CODE, "ServiceUnavailable");
    assert!(STATUS_LINE.starts_with("HTTP/1.1 503 "));
    // Oracle 2: SEAM-20's registry classifies the code the lb answers with as kind not_ready.
    let e = registry::lookup(dep::DEP_NOT_READY).expect("DEP_NOT_READY is registered");
    assert_eq!(e.kind(), ErrorKind::NotReady);
    // The document is §3.22's template, with the registered message and the response's own id.
    let id = mint();
    let doc = error_document(&id);
    assert_eq!(
        doc,
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>ServiceUnavailable</Code><Message>{}</Message><Resource/><RequestId>{id}</RequestId><HostId/></Error>",
            e.message()
        )
    );
    let get = String::from_utf8(render(false, &id)).expect("ascii");
    assert_eq!(
        get,
        format!(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nx-amz-request-id: {id}\r\nConnection: close\r\n\r\n{doc}",
            doc.len()
        )
    );
    // HEAD: SEAM-07 §3.22, status only, no body; the id still (INV-S3-40: every response).
    assert_eq!(
        render(true, &id),
        format!("HTTP/1.1 503 Service Unavailable\r\nx-amz-request-id: {id}\r\nConnection: close\r\n\r\n")
            .into_bytes()
    );
}

/// SEAM-07 INV-S3-40 and §3.22 (0.4), on `render` and on the bytes real connections send: one minted id per response,
/// in the header and (GET) in `<RequestId>`, parsing back as a `RequestId`; two responses, two ids; no `x-amz-id-2`
/// and an empty `<HostId/>`. The §3.22 row itself is the second oracle: it must say `x-amz-id-2` is absent until the
/// member secret exists, or this test's "no x-amz-id-2" would be pinning a contract that is not written.
#[test]
fn every_503_carries_its_own_minted_request_id() {
    let r = row(&seam07(), "`x-amz-id-2`");
    assert!(
        r[1].contains("Emitted once the SEAM-13 member secret exists; until then absent"),
        "{r:?}"
    );
    assert!(
        r[1].contains("`<HostId/>`") && r[1].contains("is empty"),
        "{r:?}"
    );
    let (a, b) = (mint(), mint());
    assert_ne!(a, b, "two mints, two ids");
    assert_eq!(assert_minted(&render(false, &a)), a);
    assert_eq!(assert_minted(&render(true, &a)), a);
    rt().block_on(async {
        let mut seen = Vec::new();
        for request in [
            &b"GET /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\n\r\n"[..],
            b"GET /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\n\r\n",
            b"HEAD /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\n\r\n",
        ] {
            let (acc, issuer) = acceptor();
            let (addr, server) = serve_one(Limits::s3(), acc).await;
            let tcp = TcpStream::connect(addr).await.expect("connect");
            let mut c = connector(&issuer).connect(name(), tcp).await.expect("tls");
            c.write_all(request).await.expect("request");
            let mut got = Vec::new();
            c.read_to_end(&mut got).await.expect("clean close");
            assert!(got.starts_with(b"HTTP/1.1 503 "));
            let id = assert_minted(&got);
            // the id the server logged is the one it sent
            let Outcome::Answered { request_id, .. } = server.await.expect("server").0 else {
                panic!("answered")
            };
            assert_eq!(request_id, id);
            seen.push(id);
        }
        assert_ne!(seen[0], seen[1]);
        assert_ne!(seen[1], seen[2]);
        assert_ne!(seen[0], seen[2]);
    });
}

/// DENY: when no id can be minted (a failing CSPRNG, or one returning only zeros), the connection closes with no
/// response at all: never a 503 with a fixed, empty or substitute id. PRESERVE: the same harness with the lb's own
/// entropy answers (every other test here).
#[test]
fn no_minted_request_id_means_no_response() {
    // both refusals are `InvalidId`: `Broken` reports it, and the minter returns it after a run of zero draws
    for zeros in [false, true] {
        let want = DomainError::InvalidId;
        rt().block_on(async {
            let (acc, issuer) = acceptor();
            let (addr, server) = if zeros {
                serve_one_with(Limits::s3(), acc, Zeros).await
            } else {
                serve_one_with(Limits::s3(), acc, Broken).await
            };
            let tcp = TcpStream::connect(addr).await.expect("connect");
            let mut c = connector(&issuer).connect(name(), tcp).await.expect("tls");
            c.write_all(b"GET /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\n\r\n")
                .await
                .expect("request");
            let mut got = Vec::new();
            let _ = c.read_to_end(&mut got).await;
            assert!(got.is_empty(), "no response bytes: {got:?}");
            let (o, _) = server.await.expect("server");
            assert_eq!(o, Outcome::RequestIdUnavailable(want));
            assert_eq!(o.name(), "request_id_unavailable");
        });
    }
}

#[test]
fn a_get_gets_one_503_with_the_document_then_close_notify() {
    rt().block_on(async {
        let (acc, issuer) = acceptor();
        let (addr, server) = serve_one(Limits::s3(), acc).await;
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let mut c = connector(&issuer)
            .connect(name(), tcp)
            .await
            .expect("PRESERVE: SNI in the SAN completes TLS");
        assert_eq!(
            c.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(c.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
        c.write_all(b"GET /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\n\r\n")
            .await
            .expect("request");
        let mut got = Vec::new();
        // a clean EOF: the server's close_notify (a bare TCP close would be UnexpectedEof)
        c.read_to_end(&mut got)
            .await
            .expect("the response ends with close_notify");
        let id = assert_minted(&got);
        assert_eq!(got, render(false, &id));
        assert_eq!(
            server.await.expect("server").0,
            Outcome::Answered {
                head_only: false,
                capped: false,
                request_id: id
            }
        );
    });
}

#[test]
fn a_head_request_gets_the_status_and_no_body() {
    rt().block_on(async {
        let (acc, issuer) = acceptor();
        let (addr, server) = serve_one(Limits::s3(), acc).await;
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let mut c = connector(&issuer).connect(name(), tcp).await.expect("tls");
        c.write_all(b"HEAD /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\n\r\n")
            .await
            .expect("request");
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.expect("clean close");
        // INV-S3-40: the HEAD answer carries its id once, too
        let id = assert_minted(&got);
        assert_eq!(
            got,
            format!(
                "HTTP/1.1 503 Service Unavailable\r\nx-amz-request-id: {id}\r\nConnection: close\r\n\r\n"
            )
            .into_bytes()
        );
        assert_eq!(
            server.await.expect("server").0,
            Outcome::Answered {
                head_only: true,
                capped: false,
                request_id: id
            }
        );
    });
}

#[test]
fn no_sni_and_an_unknown_sni_get_access_denied() {
    // Q4 (nv-stx's #479 ruling): the refusal sends the alert rustls sends, access_denied, and the test asserts it.
    for server_name in [
        ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into()),
        ServerName::try_from("other.bed.invalid").expect("name"),
    ] {
        rt().block_on(async {
            let (acc, issuer) = acceptor();
            let (addr, server) = serve_one(Limits::s3(), acc).await;
            let tcp = TcpStream::connect(addr).await.expect("connect");
            let e = connector(&issuer)
                .connect(server_name.clone(), tcp)
                .await
                .expect_err("DENY: no certificate for this hello");
            assert_eq!(
                tls_error(&e),
                Some(rustls::Error::AlertReceived(
                    rustls::AlertDescription::AccessDenied
                )),
                "{server_name:?}: {e}"
            );
            assert_eq!(server.await.expect("server").0, Outcome::HandshakeFailed);
        });
    }
}

#[test]
fn the_handshake_is_bounded_by_its_deadline() {
    rt().block_on(async {
        let (acc, _) = acceptor();
        let (addr, server) = serve_one(short(300, 30_000), acc).await;
        // DENY: a client that connects and sends nothing is closed at the handshake deadline
        let mut tcp = TcpStream::connect(addr).await.expect("connect");
        let (o, took) = server.await.expect("server");
        assert_eq!(o, Outcome::HandshakeTimeout);
        assert!(
            took >= Duration::from_millis(300) && took < Duration::from_secs(5),
            "{took:?}"
        );
        let mut b = [0u8; 1];
        assert_eq!(tcp.read(&mut b).await.expect("closed"), 0);
    });
}

#[test]
fn the_head_is_bounded_by_its_deadline() {
    rt().block_on(async {
        let (acc, issuer) = acceptor();
        let (addr, server) = serve_one(short(10_000, 300), acc).await;
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let mut c = connector(&issuer).connect(name(), tcp).await.expect("tls");
        // DENY: a head that never ends gets no response, and the connection closes at the head deadline
        c.write_all(b"GET /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\n")
            .await
            .expect("partial head");
        let mut got = Vec::new();
        c.read_to_end(&mut got)
            .await
            .expect("closed with close_notify");
        assert!(got.is_empty(), "no response to an incomplete head");
        let (o, took) = server.await.expect("server");
        assert_eq!(o, Outcome::HeadTimeout);
        assert!(took < Duration::from_secs(5), "{took:?}");
    });
}

#[test]
fn a_head_at_the_cap_is_answered_and_one_byte_short_waits() {
    for (len, answered) in [(HEAD_MAX, true), (HEAD_MAX - 1, false)] {
        rt().block_on(async {
            let (acc, issuer) = acceptor();
            let (addr, server) = serve_one(short(10_000, 1_000), acc).await;
            let tcp = TcpStream::connect(addr).await.expect("connect");
            let mut c = connector(&issuer).connect(name(), tcp).await.expect("tls");
            let mut head = b"GET /".to_vec();
            head.resize(len, b'a');
            c.write_all(&head).await.expect("head");
            let mut got = Vec::new();
            let _ = c.read_to_end(&mut got).await;
            let (o, _) = server.await.expect("server");
            match answered {
                // PRESERVE: HEAD_MAX bytes without the marker are answered at once
                true => {
                    let id = assert_minted(&got);
                    assert_eq!(got, render(false, &id));
                    assert_eq!(
                        o,
                        Outcome::Answered {
                            head_only: false,
                            capped: true,
                            request_id: id
                        }
                    );
                }
                // DENY: one byte short of the cap, the lb keeps reading until the head deadline
                false => {
                    assert_eq!(o, Outcome::HeadTimeout);
                    assert!(got.is_empty());
                }
            }
        });
    }
    assert_eq!(HEAD_MAX, REQUEST_LINE_MAX + HEADER_BLOCK_MAX + 4);
}

#[test]
fn a_client_that_closes_before_a_head_gets_no_response() {
    rt().block_on(async {
        let (acc, issuer) = acceptor();
        let (addr, server) = serve_one(Limits::s3(), acc).await;
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let mut c = connector(&issuer).connect(name(), tcp).await.expect("tls");
        c.shutdown().await.expect("close_notify");
        let mut got = Vec::new();
        let _ = c.read_to_end(&mut got).await;
        assert!(got.is_empty());
        assert_eq!(server.await.expect("server").0, Outcome::NoRequest);
    });
}

#[test]
fn an_unread_body_does_not_reset_the_response() {
    rt().block_on(async {
        let (acc, issuer) = acceptor();
        let (addr, server) = serve_one(Limits::s3(), acc).await;
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let mut c = connector(&issuer).connect(name(), tcp).await.expect("tls");
        // a PUT head declaring 1 MiB, then 64 KiB of its body the lb never reads as a request
        c.write_all(
            b"PUT /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\nContent-Length: 1048576\r\n\r\n",
        )
        .await
        .expect("head");
        c.write_all(&vec![0x5Au8; 64 * 1024]).await.expect("body");
        c.flush().await.expect("flush");
        let mut got = Vec::new();
        c.read_to_end(&mut got)
            .await
            .expect("PRESERVE: the whole 503 and a clean close_notify");
        let id = assert_minted(&got);
        assert_eq!(got, render(false, &id));
        // The drain: after the response the lb still reads (bounded) until the client's FIN, so the client's next
        // write is consumed and the close is a FIN; without it the lb would close over unread bytes and reset.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (mut raw, _) = c.into_inner();
        raw.write_all(&[0u8; 1024])
            .await
            .expect("the lb still reads");
        raw.shutdown().await.expect("FIN");
        let mut b = [0u8; 16];
        assert_eq!(
            raw.read(&mut b)
                .await
                .expect("DENY of a reset: the close is a FIN"),
            0
        );
        assert!(matches!(
            server.await.expect("server").0,
            Outcome::Answered { .. }
        ));
    });
}

// ---- the gate -----------------------------------------------------------------------------------------------------

fn ip(s: &str) -> IpAddr {
    s.parse().expect("ip")
}

#[test]
fn the_gate_caps_connections_in_aggregate_and_per_source() {
    let g = Gate::new(Limits {
        connections: 2,
        per_source: 1,
        ..Limits::s3()
    });
    let a = g
        .admit(ip("10.0.0.1"))
        .expect("PRESERVE: first from a source");
    assert_eq!(
        g.admit(ip("10.0.0.1")).err(),
        Some(Refusal::PerSource),
        "DENY: the source's budget"
    );
    let b = g.admit(ip("10.0.0.2")).expect("PRESERVE: another source");
    assert_eq!(
        g.admit(ip("10.0.0.3")).err(),
        Some(Refusal::Connections),
        "DENY: the aggregate budget"
    );
    assert_eq!(g.live(), (2, 2));
    drop(a);
    assert_eq!(g.live(), (1, 1), "a closed connection is released");
    let c = g.admit(ip("10.0.0.3")).expect("PRESERVE: room again");
    drop((b, c));
    assert_eq!(
        g.live(),
        (0, 0),
        "the per-source table holds only live sources"
    );
}

/// The per-source cap is a configuration key (calibrated 12 November 2026: one MLPerf DLIO client host drives 256
/// sockets per simulated accelerator). ALLOW: the default admits 1,024 connections from one source, and every one up
/// to 4,096; the 4,097th is refused per source. DENY: a configured lower cap still refuses past its limit while
/// another source is admitted; the aggregate cap holds whatever the per-source cap, and a configured cap above it is
/// clamped to it.
#[test]
fn the_per_source_cap_is_configurable_with_a_default_of_4096() {
    let g = Gate::new(Limits::s3());
    let mut held = Vec::new();
    for i in 0..1_024 {
        held.push(
            g.admit(ip("10.0.0.1"))
                .unwrap_or_else(|e| panic!("ALLOW: connection {i} from one source: {e:?}")),
        );
    }
    for _ in 1_024..4_096 {
        held.push(g.admit(ip("10.0.0.1")).expect("ALLOW: up to the default"));
    }
    assert_eq!(
        g.admit(ip("10.0.0.1")).err(),
        Some(Refusal::PerSource),
        "DENY: past the default of 4,096"
    );
    let _other = g.admit(ip("10.0.0.2")).expect("PRESERVE: another source");
    drop(held);

    // a configured lower cap still refuses past its limit
    let g = Gate::new(Limits::s3().with_per_source(Some(16)));
    let mine: Vec<_> = (0..16)
        .map(|_| g.admit(ip("10.0.0.1")).expect("ALLOW: within 16"))
        .collect();
    assert_eq!(
        g.admit(ip("10.0.0.1")).err(),
        Some(Refusal::PerSource),
        "DENY: past the configured 16"
    );
    let _other = g.admit(ip("10.0.0.2")).expect("PRESERVE: another source");
    drop(mine);

    // the aggregate cap still holds: 8,192 in all, from sources each under their own cap
    let g = Gate::new(Limits::s3());
    let mut all = Vec::new();
    for i in 0..8_192u32 {
        let [_, _, a, b] = (i / 4_000).to_be_bytes();
        let src = IpAddr::from([10, a, b, 1]);
        all.push(g.admit(src).expect("ALLOW: within the aggregate"));
    }
    assert_eq!(
        g.admit(ip("10.9.9.9")).err(),
        Some(Refusal::Connections),
        "DENY: the aggregate cap, from a new source"
    );
    // a configured cap above the aggregate is clamped to it
    assert_eq!(
        Limits::s3().with_per_source(Some(100_000)).per_source,
        8_192
    );
    assert_eq!(Limits::s3().with_per_source(None), Limits::s3());
}

#[test]
fn the_source_key_is_an_ipv4_address_or_an_ipv6_slash_64() {
    assert_eq!(SourceKey::of(ip("10.0.0.1")), SourceKey::V4([10, 0, 0, 1]));
    assert_eq!(
        SourceKey::of(ip("::ffff:10.0.0.1")),
        SourceKey::V4([10, 0, 0, 1]),
        "an IPv4-mapped address is its IPv4 source"
    );
    assert_eq!(
        SourceKey::of(ip("2001:db8::1")),
        SourceKey::of(ip("2001:db8::ffff:1")),
        "one /64"
    );
    assert_ne!(
        SourceKey::of(ip("2001:db8::1")),
        SourceKey::of(ip("2001:db8:0:1::1")),
        "another /64"
    );
    let g = Gate::new(Limits {
        per_source: 1,
        ..Limits::s3()
    });
    let _a = g.admit(ip("2001:db8::1")).expect("PRESERVE");
    assert_eq!(g.admit(ip("2001:db8::2")).err(), Some(Refusal::PerSource));
    let _b = g.admit(ip("10.0.0.1")).expect("PRESERVE");
    assert_eq!(
        g.admit(ip("::ffff:10.0.0.1")).err(),
        Some(Refusal::PerSource)
    );
}

#[test]
fn handshakes_in_flight_and_their_queue_are_bounded() {
    rt().block_on(async {
        let g = Gate::new(Limits {
            handshakes: 1,
            handshake_queue: 1,
            ..Limits::s3()
        });
        let p = g.handshake().await.expect("PRESERVE: a free permit");
        let g2 = Arc::clone(&g);
        let waiter = tokio::spawn(async move { g2.handshake().await.map(drop) });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        // bounded: a gate that let this one wait instead would block here, so a hang is a failure, never a pass
        let third = tokio::time::timeout(Duration::from_secs(2), g.handshake())
            .await
            .expect("DENY at once, never a wait");
        assert_eq!(
            third.err(),
            Some(Refusal::HandshakeQueue),
            "DENY: the queue is full"
        );
        drop(p);
        assert_eq!(
            waiter.await.expect("waiter"),
            Ok(()),
            "PRESERVE: the queued one proceeds"
        );
    });
}

/// #1998 (review M2, the XO's ask): `net.listeners.lb_s3.max_connections_per_source` reaches the listener's gate. The
/// config goes through `listener_start`, as `run_with` does, into `serve::run`, the product accept loop. DENY: with 16
/// configured, the 17th connection from one source is reset. PRESERVE: with the key unset (the 4,096 default), the same
/// 17th connection completes TLS and is answered.
#[test]
fn the_configured_per_source_cap_reaches_the_listeners_gate() {
    for cap in [Some(16usize), None] {
        rt().block_on(async {
            let mut c = cfg("lo", "127.0.0.1", 0);
            c.lb_s3_per_source = cap;
            let start = crate::listener_start(&c, &crate::Start::default());
            // enough handshake slots that the 16 idle connections never delay the 17th's handshake
            let limits = Limits {
                handshakes: 64,
                ..start.serve
            };
            let (acc, issuer) = acceptor();
            let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("harness: bind");
            let addr = l.local_addr().expect("addr");
            let server = tokio::spawn(async move {
                let mut tasks = tokio::task::JoinSet::new();
                let open = std::sync::Arc::default();
                let _never = run(l, acc, limits, None, &mut tasks, &open).await;
            });
            // the listen queue is FIFO, so these 16 are admitted before the 17th
            let mut held = Vec::new();
            for _ in 0..16 {
                held.push(TcpStream::connect(addr).await.expect("connect"));
            }
            let tcp = TcpStream::connect(addr).await.expect("connect");
            if cap.is_some() {
                let mut tcp = tcp;
                let mut b = [0u8; 1];
                let got = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut b))
                    .await
                    .expect("DENY at once, never a wait");
                assert_eq!(
                    got.expect_err("DENY: the 17th from one source is reset")
                        .kind(),
                    std::io::ErrorKind::ConnectionReset
                );
            } else {
                let mut tls = tokio::time::timeout(
                    Duration::from_secs(5),
                    connector(&issuer).connect(name(), tcp),
                )
                .await
                .expect("PRESERVE: no wait")
                .expect("PRESERVE: the default admits the 17th");
                tls.write_all(b"GET /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\n\r\n")
                    .await
                    .expect("request");
                let mut got = Vec::new();
                tls.read_to_end(&mut got).await.expect("clean close");
                assert!(!got.is_empty(), "PRESERVE: answered");
            }
            drop(held);
            server.abort();
        });
    }
}

#[test]
fn a_refused_connection_is_reset_and_a_dropped_one_is_closed() {
    rt().block_on(async {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        let addr = l.local_addr().expect("addr");
        for reset in [true, false] {
            let mut c = TcpStream::connect(addr).await.expect("connect");
            let (s, _) = l.accept().await.expect("accept");
            if reset {
                refuse(s);
            } else {
                drop(s);
            }
            let mut b = [0u8; 1];
            let got = c.read(&mut b).await;
            if reset {
                // DENY: SEAM-07 §3.3 "Refuse accept (TCP RST)"
                assert_eq!(
                    got.expect_err("a reset").kind(),
                    std::io::ErrorKind::ConnectionReset
                );
            } else {
                // the pair: an ordinary close is a FIN, so the reset above is the refusal's own
                assert_eq!(got.expect("a FIN"), 0);
            }
        }
    });
}

/// The handshake permit on the real connection path (SEAM-12 INV-NET-18 interim, SEAM-07 §3.3): DENY, with no
/// handshake slot and no queue, `connection` refuses before TLS with a reset and `Refused(HandshakeQueue)`; PRESERVE,
/// with one slot and still no queue, the same path completes TLS and answers the 503.
#[test]
fn connection_takes_a_handshake_permit_or_is_refused() {
    for slots in [0usize, 1] {
        rt().block_on(async {
            let limits = Limits {
                handshakes: slots,
                handshake_queue: 0,
                ..Limits::s3()
            };
            let (acc, issuer) = acceptor();
            let (addr, server) = serve_one(limits, acc).await;
            let tcp = TcpStream::connect(addr).await.expect("connect");
            if slots == 0 {
                let mut tcp = tcp;
                let mut b = [0u8; 1];
                assert_eq!(
                    tcp.read(&mut b).await.expect_err("a reset").kind(),
                    std::io::ErrorKind::ConnectionReset
                );
                assert_eq!(
                    server.await.expect("server").0,
                    Outcome::Refused(Refusal::HandshakeQueue)
                );
            } else {
                let mut c = connector(&issuer).connect(name(), tcp).await.expect("tls");
                c.write_all(b"GET /bucket/key HTTP/1.1\r\nHost: lb.bed.invalid\r\n\r\n")
                    .await
                    .expect("request");
                let mut got = Vec::new();
                c.read_to_end(&mut got).await.expect("clean close");
                let id = assert_minted(&got);
                assert_eq!(got, render(false, &id));
                assert!(matches!(
                    server.await.expect("server").0,
                    Outcome::Answered { .. }
                ));
            }
        });
    }
}

// ---- inputs, plan and bind ----------------------------------------------------------------------------------------

fn write(dir: &Path, name: &str, s: &str) -> PathBuf {
    fixtures::write(dir, name, s.as_bytes(), 0o644)
}

#[test]
fn the_sni_names_are_the_leaf_san_dns_names_and_an_ip_only_leaf_is_refused() {
    let d = scratch("san");
    let id = id();
    let p = write(&d, "s3.pem", &id.chain_pem);
    let (names, leaf) = chain_names(&p).expect("PRESERVE: a DNS SAN");
    assert_eq!(names, [NAME]);
    assert_eq!(leaf, id.chain[0].as_ref());
    // DENY: a leaf whose SAN is an IP address only (the T1 bed's certificate today) serves no SNI name
    let store = MemStore::default();
    store.generate("mk").expect("mk");
    let chain = issue_mgmt_chain(
        &store,
        "mk",
        "leaf",
        &NodeId::from_bytes([0x5A; 16]).expect("node"),
        &[MgmtSan::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))],
        IssueTime(now_s()),
    )
    .expect("an IP-only chain");
    let pem: String = chain
        .chain
        .iter()
        .map(|c| fixtures::pem("CERTIFICATE", c.as_ref()))
        .collect();
    let ip_only = write(&d, "ip.pem", &pem);
    let e = chain_names(&ip_only).expect_err("DENY");
    assert!(
        matches!(e, LbConfigError::Field { key: "identity.files.s3_cert_chain", rule } if rule.contains("no DNS name")),
        "{e:?}"
    );
    // DENY: a file that is no certificate
    let junk = write(&d, "junk.pem", "not pem");
    assert!(chain_names(&junk).is_err());
}

fn cfg(interface: &str, address: &str, port: u16) -> LbConfig {
    LbConfig {
        frontend: PlaneBinding {
            plane: NetworkPlane::Frontend,
            interface: IfName::new(interface).expect("ifname"),
            addresses: vec![address.parse().expect("address")],
            link_layer: None,
            expected_mtu: None,
        },
        lb_s3: ListenerOverride {
            listener: LB_S3,
            instance: 0,
            port: Some(port),
            address: None,
            disabled: false,
        },
        lb_s3_per_source: None,
        readiness: None,
        runtime_dir: PathBuf::from("/run/nvstx-bed"),
        placement: None,
        storage_rpc_rel: crate::config::storage_socket(crate::config::STORAGE_RPC)
            .expect("registry row 0x0021"),
        storage_payload_rel: crate::config::storage_socket(crate::config::STORAGE_PAYLOAD)
            .expect("registry row 0x0022"),
        identity_store: None,
        identity_feed: None,
        identity: IdentityFiles {
            service_cert_chain: PathBuf::from("/x"),
            service_key: PathBuf::from("/x"),
            trust_bundle: PathBuf::from("/x"),
            s3_cert_chain: PathBuf::from("/x"),
            s3_key: PathBuf::from("/x"),
            admission_result: PathBuf::from("/x"),
            admission_signers: PathBuf::from("/x"),
            endpoints: None,
            stage_spool: None,
        },
        topology: Topology {
            site: "bed".into(),
            rack: "bed".into(),
            server: "lb".into(),
        },
        exec_sessions: 1,
        put_local_preference: false,
        lbs_per_storage: 1,
        md5_workers: None,
        md5_self_requeue: false,
        storage_targets: Vec::new(),
        compat_profile: false,
        #[cfg(feature = "provider-cp-018")]
        cp018_provider: None,
        #[cfg(feature = "provider-cuobject-rdma")]
        cuobject: None,
        #[cfg(feature = "dev-worker")]
        dev_worker: None,
        metering: None,
        metering_append: false,
        generation: 3,
        release: [0xAB; 32],
    }
}

fn node() -> NodeId {
    NodeId::from_bytes([0x5A; 16]).expect("node")
}

#[test]
fn the_bind_plan_is_nv_stx_nets_and_refuses_a_platform_interface_and_a_wildcard() {
    // PRESERVE: an ordinary or management interface, the configured address and port
    for i in ["lo", "ens5", "oob_net0"] {
        let (addr, interface) = plan(&cfg(i, "127.0.0.1", 9443), node()).expect(i);
        assert_eq!(addr, "127.0.0.1:9443".parse::<SocketAddr>().expect("addr"));
        assert_eq!(interface.as_str(), i);
    }
    assert_eq!(
        interface_class(&IfName::new("lo").expect("i")),
        InterfaceClass::Ordinary
    );
    assert_eq!(
        interface_class(&IfName::new("oob_net0").expect("i")),
        InterfaceClass::Management
    );
    // DENY: the RShim interface (SEAM-12 INV-NET-23) and a wildcard address (INV-NET-01)
    assert_eq!(
        plan(&cfg("tmfifo_net0", "192.168.100.2", 9443), node()),
        Err(field("net.frontend", "NET_BIND_PLANE_FORBIDDEN"))
    );
    assert_eq!(
        plan(&cfg("lo", "0.0.0.0", 9443), node()),
        Err(field("net.frontend", "NET_BIND_WILDCARD_FORBIDDEN"))
    );
    assert_eq!(
        plan(&cfg("lo", "::", 9443), node()),
        Err(field("net.frontend", "NET_BIND_WILDCARD_FORBIDDEN"))
    );
}

#[test]
fn an_occupied_port_is_78_and_a_free_one_binds() {
    rt().block_on(async {
        let held = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("harness: bind");
        let addr = held.local_addr().expect("addr");
        // DENY: EADDRINUSE is NET_BIND_PORT_IN_USE, exit 78 (never another port, never a restart loop)
        let e = bind(addr).expect_err("the port is taken");
        assert_eq!(e, BindError::InUse);
        assert_eq!(e.exit_code(), 78);
        assert_eq!(
            e.code().and_then(nv_stx_errors::ErrorCode::name),
            Some("NET_BIND_PORT_IN_USE")
        );
        drop(held);
        // PRESERVE: the same address binds once it is free, and accepts
        let l = bind(addr).expect("free");
        let c = TcpStream::connect(addr);
        let (s, c) = tokio::join!(l.accept(), c);
        assert!(s.is_ok() && c.is_ok());
        // an absent address: EADDRNOTAVAIL, 78
        let absent = bind("192.0.2.1:9443".parse().expect("addr")).expect_err("not local");
        assert_eq!(absent, BindError::AddressAbsent);
        assert_eq!(absent.exit_code(), 78);
    });
}

/// WP-D0-04 task 5: an absent address is waited for, not exited on. The bind is tried again on the same address every
/// pause (the start path's is SEAM-20's `after_change` floor, 30 s); the wait is reported once; the socket is bound
/// when the address appears, and listens only when asked. A port in use still fails at once (78), and a stop during
/// the wait is a clean `None`.
#[test]
fn an_absent_address_is_waited_for_and_binds_when_it_appears() {
    assert!(BIND_POLL >= Duration::from_secs(30));
    rt().block_on(async {
        let addr: SocketAddr = "192.0.2.1:9443".parse().expect("addr");
        let pause = Duration::from_millis(100);
        // the address "appears" on the third try: the first two are EADDRNOTAVAIL from the real bind
        let mut tries = Vec::new();
        let mut reported = 0;
        let started = Instant::now();
        let sock = bind_when_present(
            addr,
            |a| {
                tries.push(a);
                if tries.len() < 3 {
                    bind_socket(a)
                } else {
                    bind_socket((Ipv4Addr::LOCALHOST, 0).into())
                }
            },
            || reported += 1,
            pause,
            std::future::pending(),
        )
        .await
        .expect("no other error")
        .expect("bound, not stopped");
        // only ever the configured address, the wait reported once, one pause between tries
        assert_eq!(tries, vec![addr; 3]);
        assert_eq!(reported, 1);
        assert!(started.elapsed() >= pause * 2);
        // bound, not listening: nothing accepts until listen
        let local = sock.local_addr().expect("bound");
        assert!(TcpStream::connect(local).await.is_err());
        let l = listen(sock).expect("listens");
        let (s, c) = tokio::join!(l.accept(), TcpStream::connect(local));
        assert!(s.is_ok() && c.is_ok());

        // a port in use is not waited out
        let held = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("harness: bind");
        let taken = held.local_addr().expect("addr");
        let e = bind_when_present(taken, bind_socket, || {}, pause, std::future::pending())
            .await
            .expect_err("the port is taken");
        assert_eq!((e, e.exit_code()), (BindError::InUse, 78));
        // the start path's probe waits only on absence: a taken port goes on to the session and the bind proper
        assert_eq!(address_present(taken), Ok(()));
        assert_eq!(address_present(addr), Err(BindError::AddressAbsent));

        // a stop while waiting: None, nothing bound
        let r = bind_when_present(
            addr,
            bind_socket,
            || {},
            pause,
            tokio::time::sleep(Duration::from_millis(250)),
        )
        .await
        .expect("no other error");
        assert!(r.is_none());
    });
}

/// The SEAM-12 §3.3 row 0x0010 (L260) and the §3.7 `s3` row, read from the seam document: the restated spec and the
/// backlog must not drift from them.
#[test]
fn the_lb_s3_spec_matches_the_seam_12_rows() {
    let doc = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../PLANS/architecture/seams/SEAM-12-network-topology.md"),
    )
    .expect("harness: SEAM-12");
    let r = row(&doc, "0x0010");
    let s = lb_s3_spec().expect("the generated registry has lb.s3");
    assert_eq!(s.id, LB_S3);
    assert_eq!(s.name, LB_S3_NAME);
    assert_eq!(s.default_port, Some(crate::config::LB_S3_DEFAULT_PORT));
    assert_eq!(r[1], format!("`{}`", s.name));
    assert_eq!(r[3], "Frontend");
    assert_eq!(s.plane, NetworkPlane::Frontend);
    // the transport cell, parsed: "TCP, TLS (<P> policy), `<alpn>`...; <later notes>"
    let parts: Vec<&str> = r[4].split(';').next().expect("cell").split(", ").collect();
    assert_eq!(parts.first(), Some(&"TCP"), "{r:?}");
    let policy = parts
        .get(1)
        .and_then(|p| p.strip_prefix("TLS ("))
        .and_then(|p| p.strip_suffix(" policy)"))
        .unwrap_or_else(|| panic!("harness: no TLS policy in {r:?}"));
    assert_eq!(
        s.tls_policy.map(str::to_owned),
        Some(format!("tls.{}", policy.to_ascii_lowercase()))
    );
    let alpn: Vec<&str> = parts
        .iter()
        .skip(2)
        .filter_map(|p| p.strip_prefix('`').and_then(|p| p.strip_suffix('`')))
        .collect();
    let ListenerTransport::TcpTls { alpn: served } = &s.transport else {
        panic!("lb.s3 is TCP + TLS: {:?}", s.transport);
    };
    assert_eq!(
        alpn,
        served.to_vec(),
        "the ALPN tokens before the first ';'"
    );
    assert_eq!(r[5].parse::<u16>().ok(), s.default_port);
    assert_eq!(r[8], "`s3`");
    assert_eq!(s.preauth, PreAuthClass::S3);
    // the §3.7 `s3` row, each cell parsed (numbers, `N s` durations and the handshake factor and queue)
    let s3 = row(&doc, "`s3`");
    let n = |c: &str| -> u64 {
        c.replace(',', "")
            .parse()
            .unwrap_or_else(|_| panic!("harness: {c}"))
    };
    let secs = |c: &str| -> u64 {
        n(c.split(" (")
            .next()
            .and_then(|v| v.strip_suffix(" s"))
            .unwrap_or_else(|| panic!("harness: {c}")))
    };
    let l = Limits::s3();
    assert_eq!(n(&s3[2]), ACCEPT_BACKLOG as u64);
    assert_eq!(n(&s3[3]), l.connections as u64);
    // the per-source cell is the default, then the key that configures it in parentheses
    assert_eq!(
        n(s3[4].split(" (").next().unwrap_or_default()),
        l.per_source as u64
    );
    let (factor, queue) = (
        factor_in(&s3[5], " × CPU cores"),
        queue_in(&s3[5], "a queue of up to "),
    );
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    assert_eq!((l.handshakes, l.handshake_queue), (factor * cores, queue));
    assert_eq!(secs(&s3[8]), l.handshake.as_secs());
    assert_eq!(secs(&s3[9]), l.idle.as_secs());
}

/// `k` of `"<k><mark>..."`: the per-core factor of a handshake row (SEAM-12 §3.7, SEAM-07 §3.3).
fn factor_in(cell: &str, mark: &str) -> usize {
    cell.split_once(mark)
        .and_then(|(k, _)| k.trim().parse().ok())
        .unwrap_or_else(|| panic!("harness: no factor in {cell}"))
}

/// `q` of `"...<mark><q> ..."`, thousands separators allowed: the queue bound of a handshake row.
fn queue_in(cell: &str, mark: &str) -> usize {
    cell.split_once(mark)
        .and_then(|(_, q)| q.split_whitespace().next())
        .and_then(|q| q.trim_end_matches(',').replace(',', "").parse().ok())
        .unwrap_or_else(|| panic!("harness: no queue in {cell}"))
}

/// SEAM-07 §3.3's S3 listener values, read from the seam document.
#[test]
fn the_limits_are_seam_07s() {
    let doc = seam07();
    // a row's value converted by its own unit column: `s` to seconds, `KiB` to bytes, counts as they are; any other
    // unit is a harness failure, so a unit change in the document cannot pass silently
    let value = |first: &str, unit: &str| -> u64 {
        let r = row(&doc, first);
        assert_eq!(r[2], unit, "the unit of {first}");
        let v: u64 = r[1]
            .replace(',', "")
            .parse()
            .unwrap_or_else(|_| panic!("harness: {first}"));
        match unit {
            "KiB" => v * 1024,
            "s" | "connections" | "requests" => v,
            other => panic!("harness: unit {other}"),
        }
    };
    let l = Limits::s3();
    assert_eq!(
        value("Unauthenticated connections, aggregate", "connections"),
        l.connections as u64
    );
    assert_eq!(
        value("Unauthenticated connections per source", "connections"),
        l.per_source as u64
    );
    assert_eq!(value("TLS handshake deadline", "s"), l.handshake.as_secs());
    assert_eq!(
        value(
            "Request head read deadline (first byte to end of headers)",
            "s"
        ),
        l.head.as_secs()
    );
    assert_eq!(
        value("Request line + target length", "KiB"),
        REQUEST_LINE_MAX as u64
    );
    assert_eq!(value("Header block total", "KiB"), HEADER_BLOCK_MAX as u64);
    // "2 x CPU cores reserved for TLS" with "Queue up to 1,024 then refuse": factor and queue, parsed
    let hs = row(&doc, "TLS handshakes in progress, aggregate");
    assert_eq!(hs[2], "handshakes", "the unit of the handshake row");
    let factor = factor_in(&hs[1], " x CPU cores");
    let queue = queue_in(&hs[3], "Queue up to ");
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    assert_eq!((l.handshakes, l.handshake_queue), (factor * cores, queue));
    // P5-3d-2: the keep-alive bounds of the S3 front end
    assert_eq!(
        value("Idle keep-alive between requests", "s"),
        l.idle.as_secs()
    );
    assert_eq!(
        value("Requests per connection", "requests") as usize,
        l.requests_per_connection
    );
}

/// An accepted lb.s3 connection gets TCP_NODELAY (b1, 7 November 2026: Nagle held each response's last segment for
/// the client's 40 ms delayed ACK). The oracle is the kernel's own `getsockopt`, read on the accepted socket, which
/// starts with Nagle on, so the check can fail.
#[test]
fn an_accepted_connection_has_nagle_off() {
    let rt = rt();
    let l = rt
        .block_on(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
        .expect("harness: bind");
    let addr = l.local_addr().expect("harness: addr");
    let c =
        std::thread::spawn(move || std::net::TcpStream::connect(addr).expect("harness: connect"));
    let (tcp, _) = rt.block_on(l.accept()).expect("harness: accept");
    let _client = c.join().expect("harness: client thread");
    assert!(
        !tcp.nodelay().expect("getsockopt"),
        "a fresh accepted socket has Nagle on"
    );
    super::nodelay(&tcp);
    assert!(
        tcp.nodelay().expect("getsockopt"),
        "the lb turned Nagle off"
    );
}
