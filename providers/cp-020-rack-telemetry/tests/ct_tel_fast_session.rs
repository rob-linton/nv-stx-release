//! S4.21 tasks 3-4: the CP-020 fast listener end to end on loopback (feature `quic`): a native
//! `web-transport-quinn` client that pins the endpoint digest, presents a ticket in the hello on the first
//! bidirectional stream, and reads `hello-ack` and NVTF datagrams; or observes the close code and that no datagram
//! arrived. SEAM-18 §3.22; the WP-M0-14 probes' client pattern. Every DENY is paired with an ALLOW.
#![cfg(feature = "quic")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use nv_stx_cp_020_rack_telemetry::baseline::Scope;
use nv_stx_cp_020_rack_telemetry::fast::{
    self, FastClock, FastHub, FastSource, ManualClock, NoFastSource, TicketPayload, close,
};
use nv_stx_telemetry::live::frames::{
    ClockState, Coverage, Entry, EntryKind, NvtfFrame, ProducerBlock, UNCERT_UNQUALIFIED, Unit,
    WALL_UNKNOWN,
};
use nv_stx_telemetry::live::traffic::{
    ByteBasis, CounterKey, KeyLevel, TrafficClass, TransferPurpose,
};
use nv_stx_types::id::{NamespaceId, PrincipalId, TenantId};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{Value, json};
use web_transport_quinn::proto::ConnectRequest;

const TENANT: &str = "tn_01h00000000000000000000031";
const NS: &str = "ns_01h00000000000000000000035";
const PRINCIPAL: &str = "pr_01h00000000000000000000041";

/// A live producer for two namespaces: tick `t` gives one block per scope whose `sample_seq` is `t` and whose
/// producer ID is the scope's namespace bytes, so a client can tell which scope a block came from.
struct TestProducer;

impl FastSource for TestProducer {
    fn is_live(&self) -> bool {
        true
    }
    fn blocks(&self, scope: &Scope, tick: u64) -> Vec<ProducerBlock> {
        vec![ProducerBlock {
            producer_id: scope.namespace,
            boot_seq: 1,
            boot_nonce: 7,
            sample_seq: tick,
            interval_start_wall_ns: WALL_UNKNOWN,
            interval_end_wall_ns: WALL_UNKNOWN,
            interval_len_us: 33_333,
            clock_uncert_us: UNCERT_UNQUALIFIED,
            coverage: Coverage::SparseComplete,
            clock_state: ClockState::Unqualified,
            flags: 0,
            missed_ticks: 0,
            entries: vec![Entry {
                key: CounterKey {
                    src_ix: 0,
                    dst_ix: 1,
                    class: TrafficClass::EncodedChunkFetch,
                    purpose: TransferPurpose::Foreground,
                    transport: 0,
                    basis: ByteBasis::Payload,
                    level: KeyLevel::NodeEdge,
                },
                kind: EntryKind::CounterPair,
                unit: Unit::Bytes,
                aux: 0,
                v1: tick.saturating_mul(1_000),
                v2: tick.saturating_sub(1).saturating_mul(1_000),
            }],
        }]
    }
}

struct Bed {
    hub: Arc<FastHub>,
    clock: Arc<ManualClock>,
    addr: SocketAddr,
    issuer: Ed25519KeyPair,
}

impl Bed {
    async fn start(source: Arc<dyn FastSource>, max_sessions: usize) -> Self {
        let clock = Arc::new(ManualClock::default());
        clock.wall.store(1_794_735_000, Ordering::SeqCst);
        clock.mono.store(1_000_000_000, Ordering::SeqCst);
        // SEAM-12 INV-NET-01: loopback only; port 0 here is the test's (fast::server::bind refuses it)
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let hub = Arc::new(
            FastHub::start(
                format!("https://{addr}{}", fast::URL_PATH),
                Arc::clone(&clock) as Arc<dyn FastClock>,
                source,
            )
            .unwrap()
            .with_max_sessions(max_sessions),
        );
        let ep = fast::server::endpoint(socket, &hub).unwrap();
        tokio::spawn(fast::server::serve(ep, Arc::clone(&hub)));
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let issuer =
            Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref())
                .unwrap();
        hub.register_issuer(issuer.public_key().as_ref().try_into().unwrap());
        Self {
            hub,
            clock,
            addr,
            issuer,
        }
    }

    fn payload(&self) -> TicketPayload {
        TicketPayload {
            ticket_id: [9; 16],
            key_id: fast::key_id(&self.issuer.public_key().as_ref().try_into().unwrap()),
            principal: PrincipalId::parse_text(PRINCIPAL).unwrap(),
            tenant: TenantId::parse_text(TENANT).unwrap(),
            namespace: NamespaceId::parse_text(NS).unwrap(),
            publisher_id: self.hub.publisher_id(),
            publisher_boot: self.hub.boot(),
            endpoint_digest: self.hub.endpoint_digest(),
            not_before: self.hub.now_ns(),
            expires: self.hub.now_ns() + fast::TICKET_LIFETIME_NS,
        }
    }

    fn sign(&self, p: &TicketPayload) -> String {
        let bytes = p.to_bytes();
        fast::encode_ticket(
            &bytes,
            self.issuer.sign(&fast::signing_input(&bytes)).as_ref(),
        )
    }
}

/// A native client's certificate check: the end-entity certificate's SHA-256 must be the pinned digest (the
/// `endpoint_digest` of its ticket answer), as WebTransport `serverCertificateHashes` does.
#[derive(Debug)]
struct Pinned {
    digest: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, end_entity.as_ref());
        if d.as_ref() == self.digest {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("endpoint digest mismatch".into()))
        }
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not offered".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

async fn connect(addr: SocketAddr, digest: [u8; 32], origin: bool) -> web_transport_quinn::Session {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned { digest, provider }))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.enable_early_data = false;
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).unwrap(),
    )));
    let conn = ep
        .connect(addr, fast::CERT_DNS_NAME)
        .unwrap()
        .await
        .unwrap();
    let url: url::Url = format!("https://{addr}{}", fast::URL_PATH).parse().unwrap();
    let mut req = ConnectRequest::new(url);
    if origin {
        req.headers.insert(
            http::header::ORIGIN,
            http::HeaderValue::from_static("https://console.example"),
        );
    }
    web_transport_quinn::Session::connect(conn, req)
        .await
        .unwrap()
}

/// What one session ended with.
#[derive(Debug, Default)]
struct Outcome {
    ack: Option<Value>,
    close: Option<u32>,
    frames: Vec<NvtfFrame>,
}

fn close_code(e: &web_transport_quinn::SessionError) -> Option<u32> {
    match e {
        web_transport_quinn::SessionError::WebTransportError(
            web_transport_quinn::WebTransportError::Closed(code, _),
        ) => Some(*code),
        _ => None,
    }
}

/// Sends `hello` (if any), reads the ack, then reads datagrams for `listen`, recording a close.
async fn run(
    session: &web_transport_quinn::Session,
    hello: Option<Value>,
    listen: Duration,
) -> Outcome {
    let mut out = Outcome::default();
    if let Some(hello) = hello {
        let Ok((mut send, mut recv)) = session.open_bi().await else {
            out.close = close_code(&session.closed().await);
            return out;
        };
        if send.write_all(hello.to_string().as_bytes()).await.is_ok()
            && send.finish().is_ok()
            && let Ok(Ok(b)) =
                tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(4_096)).await
        {
            out.ack = serde_json::from_slice(&b).ok();
        }
    }
    let deadline = tokio::time::Instant::now() + listen;
    loop {
        tokio::select! {
            d = session.read_datagram() => match d {
                Ok(d) => out.frames.push(NvtfFrame::decode(&d).unwrap()),
                Err(e) => { out.close = close_code(&e); break; }
            },
            () = tokio::time::sleep_until(deadline) => break,
        }
    }
    if out.close.is_none() {
        out.close = session.close_reason().as_ref().and_then(close_code);
    }
    out
}

fn hello(ticket: &str) -> Value {
    json!({"type": "hello", "ticket": ticket, "schemas": ["nvtf.1"], "require_unreliable": true})
}

/// ALLOW: a native client with a valid ticket gets hello-ack (fast_source live) and NVTF datagrams at ~30 Hz, every
/// block of its own scope only.
#[tokio::test]
async fn allow_a_native_session_gets_hello_ack_and_30_hz_datagrams_of_its_scope_only() {
    let bed = Bed::start(Arc::new(TestProducer), 8).await;
    let t = bed.sign(&bed.payload());
    let s = connect(bed.addr, bed.hub.endpoint_digest(), false).await;
    let o = run(&s, Some(hello(&t)), Duration::from_secs(2)).await;
    let ack = o.ack.expect("hello-ack");
    assert_eq!(ack["type"], "hello-ack");
    assert_eq!(ack["fast_source"], "live");
    assert_eq!(ack["period_us"], 33_333);
    assert!(ack["max_datagram"].as_u64().unwrap() <= 1_100);
    assert_eq!(ack["publisher_boot"], fast::hex(&bed.hub.boot()));
    // 2 s at 30 Hz is 60; loopback loss and scheduling allow a margin, never more than the clock can produce
    let n = o.frames.len();
    assert!((40..=62).contains(&n), "{n} datagrams in 2 s");
    let view = u64::from_str_radix(ack["view_id"].as_str().unwrap(), 16).unwrap();
    let ns = *NamespaceId::parse_text(NS).unwrap().as_bytes();
    let mut last = 0u64;
    for f in &o.frames {
        assert_eq!(f.view_id, view);
        assert_eq!(f.publisher_id, bed.hub.publisher_id());
        assert_eq!(f.blocks.len(), 1);
        // SEAM-18 INV-TEL-09: only the ticket's namespace
        assert_eq!(f.blocks[0].producer_id, ns);
        // SEAM-18 INV-TEL-24: one tick per datagram, never repeated
        assert!(f.blocks[0].sample_seq > last, "tick repeated");
        last = f.blocks[0].sample_seq;
    }
    s.close(0, b"done");
}

/// ALLOW (task 4): with no live producer the hello-ack says fast_source none and no datagram is sent.
#[tokio::test]
async fn allow_without_a_producer_the_ack_says_none_and_no_datagram_is_sent() {
    let bed = Bed::start(Arc::new(NoFastSource), 8).await;
    let t = bed.sign(&bed.payload());
    let s = connect(bed.addr, bed.hub.endpoint_digest(), false).await;
    let o = run(&s, Some(hello(&t)), Duration::from_millis(700)).await;
    assert_eq!(o.ack.expect("hello-ack")["fast_source"], "none");
    assert!(o.frames.is_empty());
    assert_eq!(o.close, None, "the session stays open");
    s.close(0, b"done");
}

/// One refused session: the close code, no ack and no datagram.
async fn refused(bed: &Bed, hello: Option<Value>, origin: bool) -> Outcome {
    let s = connect(bed.addr, bed.hub.endpoint_digest(), origin).await;
    let o = run(&s, hello, Duration::from_secs(7)).await;
    assert!(o.ack.is_none(), "{:?}", o.ack);
    assert!(
        o.frames.is_empty(),
        "a refused session got {} datagrams",
        o.frames.len()
    );
    o
}

#[tokio::test]
async fn deny_a_bad_signature_is_0x0101_with_nothing_sent() {
    let bed = Bed::start(Arc::new(TestProducer), 8).await;
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let other =
        Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref()).unwrap();
    let bytes = bed.payload().to_bytes();
    let forged = fast::encode_ticket(&bytes, other.sign(&fast::signing_input(&bytes)).as_ref());
    let o = refused(&bed, Some(hello(&forged)), false).await;
    assert_eq!(o.close, Some(close::TICKET_INVALID));
}

#[tokio::test]
async fn deny_no_hello_within_5_s_is_0x0101() {
    let bed = Bed::start(Arc::new(TestProducer), 8).await;
    let o = refused(&bed, None, false).await;
    assert_eq!(o.close, Some(close::TICKET_INVALID));
}

#[tokio::test]
async fn deny_an_expired_ticket_is_0x0102() {
    let bed = Bed::start(Arc::new(TestProducer), 8).await;
    let p = bed.payload();
    let t = bed.sign(&p);
    bed.clock.mono.store(p.expires, Ordering::SeqCst);
    let o = refused(&bed, Some(hello(&t)), false).await;
    assert_eq!(o.close, Some(close::EXPIRED));
}

#[tokio::test]
async fn deny_a_foreign_scope_is_0x0104() {
    let bed = Bed::start(Arc::new(TestProducer), 8).await;
    let p = TicketPayload {
        publisher_id: [0xEE; 16],
        ..bed.payload()
    };
    let o = refused(&bed, Some(hello(&bed.sign(&p))), false).await;
    assert_eq!(o.close, Some(close::SCOPE_DENIED));
}

#[tokio::test]
async fn deny_a_browser_is_0x0105() {
    let bed = Bed::start(Arc::new(TestProducer), 8).await;
    let t = bed.sign(&bed.payload());
    // an Origin header (a browser) on a valid ticket
    let o = refused(&bed, Some(hello(&t)), true).await;
    assert_eq!(o.close, Some(close::ORIGIN_REJECTED));
    // a browser hello on a valid ticket
    let mut h = hello(&t);
    h["client_kind"] = json!("browser");
    let o = refused(&bed, Some(h), false).await;
    assert_eq!(o.close, Some(close::ORIGIN_REJECTED));
}

#[tokio::test]
async fn deny_beyond_the_session_ceiling_is_0x0108() {
    let bed = Bed::start(Arc::new(NoFastSource), 1).await;
    let t = bed.sign(&bed.payload());
    let first = connect(bed.addr, bed.hub.endpoint_digest(), false).await;
    let o = run(&first, Some(hello(&t)), Duration::from_millis(200)).await;
    assert_eq!(
        o.ack.expect("the first session is admitted")["type"],
        "hello-ack"
    );
    let o = refused(&bed, Some(hello(&t)), false).await;
    assert_eq!(o.close, Some(close::CEILING));
    first.close(0, b"done");
}

/// XO ruling 2: after a rotation (fake clock), a ticket bound to the earlier digest is refused 0x0101 and nothing is
/// sent; a new handshake is served the new certificate, and a ticket bound to it is admitted.
#[tokio::test]
async fn deny_a_stale_digest_after_rotation_is_0x0101_and_the_new_one_is_served() {
    let bed = Bed::start(Arc::new(TestProducer), 8).await;
    let stale = bed.sign(&bed.payload());
    let old_digest = bed.hub.endpoint_digest();
    let now = bed.clock.mono_ns();
    bed.clock.mono.store(
        now + fast::CERT_ROTATE_AFTER_S * 1_000_000_000,
        Ordering::SeqCst,
    );
    assert_eq!(bed.hub.rotate_if_due(), Ok(true));
    let new_digest = bed.hub.endpoint_digest();
    assert_ne!(new_digest, old_digest);
    // the handshake now presents the new certificate (the client pins the new digest)
    let s = connect(bed.addr, new_digest, false).await;
    let o = run(&s, Some(hello(&stale)), Duration::from_secs(1)).await;
    assert!(o.ack.is_none() && o.frames.is_empty());
    assert_eq!(o.close, Some(close::TICKET_INVALID));
    let fresh = bed.sign(&bed.payload());
    let s = connect(bed.addr, new_digest, false).await;
    let o = run(&s, Some(hello(&fresh)), Duration::from_millis(300)).await;
    assert_eq!(o.ack.expect("hello-ack")["type"], "hello-ack");
    s.close(0, b"done");
}

/// XO ruling 1 on the wire: after the issuer key changes (an agent restart), a ticket of the earlier key is refused.
#[tokio::test]
async fn deny_a_ticket_of_the_issuer_before_a_restart_is_0x0101() {
    let bed = Bed::start(Arc::new(TestProducer), 8).await;
    let t = bed.sign(&bed.payload());
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let restarted =
        Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref()).unwrap();
    bed.hub
        .register_issuer(restarted.public_key().as_ref().try_into().unwrap());
    let o = refused(&bed, Some(hello(&t)), false).await;
    assert_eq!(o.close, Some(close::TICKET_INVALID));
}
