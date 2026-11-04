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
    reason = "tests"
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
fn acceptor() -> (TlsAcceptor, CertificateDer<'static>) {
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

fn connector(issuer: &CertificateDer<'static>) -> TlsConnector {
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

fn name() -> ServerName<'static> {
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
        runtime_dir: PathBuf::from("/run/nvstx-bed"),
        identity: IdentityFiles {
            service_cert_chain: PathBuf::from("/x"),
            service_key: PathBuf::from("/x"),
            trust_bundle: PathBuf::from("/x"),
            s3_cert_chain: PathBuf::from("/x"),
            s3_key: PathBuf::from("/x"),
            admission_result: PathBuf::from("/x"),
            admission_signers: PathBuf::from("/x"),
        },
        topology: Topology {
            site: "bed".into(),
            rack: "bed".into(),
            server: "lb".into(),
        },
        generation: 3,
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
    let s = lb_s3_spec();
    assert_eq!(r[1], format!("`{}`", s.name));
    assert_eq!(r[3], "Frontend");
    assert_eq!(s.plane, NetworkPlane::Frontend);
    assert!(
        r[4].contains("TLS (S3 policy)") && r[4].contains("`http/1.1`"),
        "{r:?}"
    );
    assert_eq!(
        s.transport,
        ListenerTransport::TcpTls {
            alpn: &["http/1.1"]
        }
    );
    assert_eq!(r[5], s.default_port.expect("port").to_string());
    assert_eq!(r[8], "`s3`");
    assert_eq!(s.preauth, PreAuthClass::S3);
    assert_eq!(s.tls_policy, Some("tls.s3"));
    let s3 = row(&doc, "`s3`");
    assert_eq!(s3[2].replace(',', ""), ACCEPT_BACKLOG.to_string());
}

/// SEAM-07 §3.3's S3 listener values, read from the seam document.
#[test]
fn the_limits_are_seam_07s() {
    let doc = seam07();
    let num = |first: &str| -> u64 {
        row(&doc, first)[1]
            .replace(',', "")
            .parse()
            .unwrap_or_else(|_| panic!("harness: {first}"))
    };
    let l = Limits::s3();
    assert_eq!(
        num("Unauthenticated connections, aggregate"),
        l.connections as u64
    );
    assert_eq!(
        num("Unauthenticated connections per source"),
        l.per_source as u64
    );
    assert_eq!(num("TLS handshake deadline"), l.handshake.as_secs());
    assert_eq!(
        num("Request head read deadline (first byte to end of headers)"),
        l.head.as_secs()
    );
    assert_eq!(
        num("Request line + target length") * 1024,
        REQUEST_LINE_MAX as u64
    );
    assert_eq!(num("Header block total") * 1024, HEADER_BLOCK_MAX as u64);
    assert!(l.handshakes >= 2 && l.handshake_queue == 1_024);
}
