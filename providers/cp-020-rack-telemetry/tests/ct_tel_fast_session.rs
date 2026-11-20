//! S4.21 tasks 3-4: the CP-020 fast listener end to end on loopback (feature `quic`): a native
//! `web-transport-quinn` client that pins the endpoint digest, presents a ticket in the hello on the first
//! bidirectional stream, and reads `hello-ack` and NVTF datagrams; or observes the close code and that no datagram
//! arrived. SEAM-18 §3.22; the WP-M0-14 probes' client pattern. Every DENY is paired with an ALLOW. The #2566 review
//! MED rows: ticketless connections beyond the session ceiling take no slot and are closed by the pre-authentication
//! deadline while a ticketed client is served; the pre-authentication cap refuses one more connection.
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
        Self::start_with(source, max_sessions, fast::MAX_PREAUTH).await
    }

    async fn start_with(
        source: Arc<dyn FastSource>,
        max_sessions: usize,
        max_preauth: usize,
    ) -> Self {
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
            .with_max_sessions(max_sessions)
            .with_max_preauth(max_preauth),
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

/// A QUIC connection to the listener (ALPN `h3`, no 0-RTT) that pins `digest` and sends nothing after the handshake:
/// no HTTP/3 SETTINGS and no WebTransport `CONNECT`. The handshake's own error when the listener refuses it.
async fn quic(
    addr: SocketAddr,
    digest: [u8; 32],
) -> Result<quinn::Connection, quinn::ConnectionError> {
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
    ep.connect(addr, fast::CERT_DNS_NAME).unwrap().await
}

async fn connect(addr: SocketAddr, digest: [u8; 32], origin: bool) -> web_transport_quinn::Session {
    let conn = quic(addr, digest).await.unwrap();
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

/// Waits up to 3 s for the hub's pre-authentication slots to drain (a refused session holds its slot through its 1 s
/// close).
async fn preauth_drained(hub: &FastHub) -> usize {
    let until = tokio::time::Instant::now() + Duration::from_secs(3);
    while hub.preauth_in_use() > 0 && tokio::time::Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    hub.preauth_in_use()
}

/// The longest a stalled pre-authentication connection may live: the deadline, the 1 s close of a refused session and
/// a scheduling margin.
const DROPPED_WITHIN: Duration =
    fast::PREAUTH_DEADLINE.saturating_add(Duration::from_millis(1_500));

/// #2566 review MED. DENY: more ticketless connections than the session ceiling, four established sessions that hold
/// without a hello and two connections stalled before their `CONNECT`, take no session slot, and each is closed by the
/// pre-authentication deadline (the sessions `0x0101`, with no datagram). ALLOW, on the same publisher at the same
/// time: a ticketed client gets hello-ack and datagrams, and keeps them after the others are closed.
#[tokio::test]
async fn deny_ticketless_connects_beyond_the_ceiling_hold_no_slot_and_a_ticketed_client_is_served()
{
    let bed = Bed::start_with(Arc::new(TestProducer), 2, 16).await;
    let digest = bed.hub.endpoint_digest();
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(connect(bed.addr, digest, false).await);
    }
    let mut stalled = Vec::new();
    for _ in 0..2 {
        stalled.push(
            quic(bed.addr, digest)
                .await
                .expect("a handshake under the cap"),
        );
    }
    assert_eq!(
        bed.hub.sessions_in_use(),
        0,
        "a ticketless connection holds no session slot"
    );
    assert_eq!(
        bed.hub.preauth_in_use(),
        6,
        "each holds one pre-authentication slot"
    );
    // ALLOW: 6 ticketless connections > the ceiling of 2, and the ticketed client is served
    let t = bed.sign(&bed.payload());
    let s = connect(bed.addr, digest, false).await;
    let o = run(&s, Some(hello(&t)), Duration::from_millis(500)).await;
    assert_eq!(o.ack.expect("hello-ack")["type"], "hello-ack");
    assert!(!o.frames.is_empty(), "the ticketed client gets datagrams");
    assert_eq!(bed.hub.sessions_in_use(), 1);
    // DENY: the deadline closes every ticketless one, and none was sent a datagram
    for h in &held {
        let e = tokio::time::timeout(DROPPED_WITHIN, h.closed())
            .await
            .expect("a session without a hello is closed by the deadline");
        assert_eq!(close_code(&e), Some(close::TICKET_INVALID));
        assert!(
            h.read_datagram().await.is_err(),
            "a ticketless session was sent a datagram"
        );
    }
    for c in &stalled {
        tokio::time::timeout(DROPPED_WITHIN, c.closed())
            .await
            .expect("a connection without a CONNECT is closed by the deadline");
    }
    assert_eq!(
        preauth_drained(&bed.hub).await,
        0,
        "every pre-authentication slot is back"
    );
    // the admitted session keeps its one slot and its datagrams
    assert_eq!(bed.hub.sessions_in_use(), 1);
    let o = run(&s, None, Duration::from_millis(300)).await;
    assert!(!o.frames.is_empty() && o.close.is_none(), "{:?}", o.close);
    s.close(0, b"done");
}

/// #2576 review MED (XO ruling, 15 November 2026: pre-auth exhaustion is MAJOR once reachable). DENY: 32 clients whose
/// Initials reach the publisher from a source that cannot receive (a one-way relay, as a spoofed source address is:
/// the publisher's Retry is never seen) take no pre-authentication slot and no session slot, against a cap of 2.
/// ALLOW, at the same time: a client at a real address passes the Retry, is admitted with its ticket and gets datagrams.
#[tokio::test]
async fn deny_initials_from_an_unvalidated_address_take_no_preauth_slot() {
    let bed = Bed::start_with(Arc::new(TestProducer), 2, 2).await;
    let digest = bed.hub.endpoint_digest();
    // the one-way relay: client datagrams go to the publisher, the publisher's answers (its Retry) are dropped
    let relay = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let relay_addr = relay.local_addr().unwrap();
    let pump = {
        let relay = Arc::clone(&relay);
        let to = bed.addr;
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, from)) = relay.recv_from(&mut buf).await {
                if from != to {
                    let _ = relay.send_to(&buf[..n], to).await;
                }
            }
        })
    };
    let spoofed: Vec<_> = (0..32)
        .map(|_| tokio::spawn(quic(relay_addr, digest)))
        .collect();
    // the Initials (and their retransmissions) arrive while this waits
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        bed.hub.preauth_in_use(),
        0,
        "an Initial from an unvalidated address holds no pre-authentication slot"
    );
    assert_eq!(bed.hub.sessions_in_use(), 0);
    // ALLOW: a real client passes the Retry and is served, the cap of 2 notwithstanding
    let t = bed.sign(&bed.payload());
    let s = connect(bed.addr, digest, false).await;
    let o = run(&s, Some(hello(&t)), Duration::from_millis(500)).await;
    assert_eq!(o.ack.expect("hello-ack")["type"], "hello-ack");
    assert!(!o.frames.is_empty(), "the validated client gets datagrams");
    assert_eq!(
        bed.hub.preauth_in_use(),
        0,
        "the unvalidated Initials still hold nothing"
    );
    s.close(0, b"done");
    for h in spoofed {
        h.abort();
    }
    pump.abort();
}

/// #2566 review MED. DENY: a connection that stalls before its `CONNECT` is closed by the pre-authentication
/// deadline, and an established session that sends no hello is closed `0x0101` by it, each well inside SEAM-18
/// §3.22's 5 s; neither holds a slot afterwards. ALLOW: a hello sent at once on the same publisher is admitted and
/// gives its pre-authentication slot back.
#[tokio::test]
async fn deny_a_stalled_preauth_connection_is_dropped_by_the_deadline() {
    let bed = Bed::start(Arc::new(NoFastSource), 8).await;
    let digest = bed.hub.endpoint_digest();
    let t0 = std::time::Instant::now();
    let c = quic(bed.addr, digest).await.expect("handshake");
    tokio::time::timeout(DROPPED_WITHIN, c.closed())
        .await
        .expect("closed by the deadline");
    let took = t0.elapsed();
    assert!(
        took >= fast::PREAUTH_DEADLINE.saturating_sub(Duration::from_millis(200)),
        "closed at {took:?}, before the deadline"
    );
    let t1 = std::time::Instant::now();
    let s = connect(bed.addr, digest, false).await;
    let e = tokio::time::timeout(DROPPED_WITHIN, s.closed())
        .await
        .expect("closed by the deadline");
    assert_eq!(close_code(&e), Some(close::TICKET_INVALID));
    assert!(t1.elapsed() < fast::HELLO_DEADLINE, "{:?}", t1.elapsed());
    assert_eq!(preauth_drained(&bed.hub).await, 0);
    assert_eq!(bed.hub.sessions_in_use(), 0);
    // ALLOW
    let t = bed.sign(&bed.payload());
    let s = connect(bed.addr, digest, false).await;
    let o = run(&s, Some(hello(&t)), Duration::from_millis(300)).await;
    assert_eq!(o.ack.expect("hello-ack")["type"], "hello-ack");
    assert_eq!(bed.hub.sessions_in_use(), 1);
    assert_eq!(
        bed.hub.preauth_in_use(),
        0,
        "an admitted session gives its pre-authentication slot back"
    );
    s.close(0, b"done");
}

/// SEAM-12 INV-NET-18. DENY: at the pre-authentication cap one more connection is refused before its handshake.
/// ALLOW: once the deadline has closed the stalled ones, a ticketed client is admitted.
#[tokio::test]
async fn deny_beyond_the_preauth_cap_is_refused_until_the_deadline_frees_a_slot() {
    let bed = Bed::start_with(Arc::new(NoFastSource), 8, 2).await;
    let digest = bed.hub.endpoint_digest();
    let a = quic(bed.addr, digest).await.expect("first under the cap");
    let b = quic(bed.addr, digest).await.expect("second under the cap");
    assert!(
        quic(bed.addr, digest).await.is_err(),
        "a third connection is refused at the cap"
    );
    for c in [&a, &b] {
        tokio::time::timeout(DROPPED_WITHIN, c.closed())
            .await
            .expect("closed by the deadline");
    }
    assert_eq!(preauth_drained(&bed.hub).await, 0);
    let t = bed.sign(&bed.payload());
    let s = connect(bed.addr, digest, false).await;
    let o = run(&s, Some(hello(&t)), Duration::from_millis(300)).await;
    assert_eq!(o.ack.expect("hello-ack")["type"], "hello-ack");
    s.close(0, b"done");
}

/// S4.21 task 4: the real `nv-stx-cp-020-rack-telemetry` binary of this build (the default features since S4.21),
/// socket-activated as `tests/main_activation.rs` does, with `NVSTX_CP020_FAST_ADDR` set as its unit would set it.
mod binary {
    use super::*;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};

    use nv_stx_extension_api::provider_channel::host::{
        DispatchIds, FamilyRef, HostSession, ProviderExpectation, ReconcileRef, Timeouts,
    };
    use nv_stx_mgmt_api::dispatch::{DispatchRequest, ScopeKind, ScopeRef};

    const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-cp-020-rack-telemetry");
    const DIGEST_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    /// fds 3 and 4 from the parent's stdin and stdout, `LISTEN_PID` = this shell's pid, then `exec` (pid kept).
    const SHIM2: &str =
        "exec 3<&0 4>&1 0</dev/null 1>/dev/null; LISTEN_PID=$$; export LISTEN_PID; exec \"$0\"";

    struct Provider {
        child: Child,
        dir: PathBuf,
        mgmt: HostSession,
    }

    impl Drop for Provider {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Provider {
        /// Kill the provider and return everything it wrote to its piped stderr (empty if already taken).
        fn kill_and_stderr(&mut self) -> String {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let mut err = String::new();
            if let Some(mut pipe) = self.child.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut pipe, &mut err);
            }
            err
        }
    }

    /// The binary with its two socket-unit listeners and `fast_addr` as its unit's NVSTX_CP020_FAST_ADDR; the agent's
    /// management session (this test's account) after the exclusive handshake.
    fn start(tag: &str, fast_addr: &str) -> Provider {
        let dir = std::env::temp_dir().join(format!("cp020-fast-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let uid = std::fs::metadata(&dir).unwrap().uid();
        let (nvpv, mgmt) = (dir.join("nvpv.sock"), dir.join("mgmt.sock"));
        let (ln, lm) = (
            UnixListener::bind(&nvpv).unwrap(),
            UnixListener::bind(&mgmt).unwrap(),
        );
        let child = Command::new("/bin/sh")
            .args(["-c", SHIM2])
            .arg(BIN)
            .env("LISTEN_FDS", "2")
            .env("LISTEN_FDNAMES", "nvpv:mgmt")
            .env("NVSTX_PROVIDER_RELEASE_DIGEST", DIGEST_HEX)
            .env("NVSTX_PROVIDER_HOST_UID", uid.wrapping_add(1).to_string())
            .env("NVSTX_PROVIDER_AGENT_UID", uid.to_string())
            .env(fast::ENV_FAST_ADDR, fast_addr)
            .stdin(Stdio::from(OwnedFd::from(ln)))
            .stdout(Stdio::from(OwnedFd::from(lm)))
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the provider");
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&fast::unhex(DIGEST_HEX).unwrap());
        let dialled = HostSession::dial(&mgmt).expect("connect mgmt.sock");
        let session = HostSession::handshake_exclusive_dialled(
            dialled,
            &ProviderExpectation {
                admitted_digest: digest,
                families: vec![FamilyRef {
                    id: "nv-stx.mgmt-handler.v1".to_owned(),
                    major: 1,
                }],
                peer_uid: Some(uid),
            },
            Timeouts::default(),
        )
        .expect("the agent's management handshake");
        Provider {
            child,
            dir,
            mgmt: session,
        }
    }

    /// The agent's routed `DISPATCH` of the sessions route with `issuer_key`: the provider's status, and the answer.
    fn sessions(p: &mut Provider, issuer_key: &[u8]) -> (String, Option<Value>) {
        let route = prost::Message::encode_to_vec(&DispatchRequest {
            request_id: vec![0x21; 16],
            operation: fast::SESSIONS_OPERATION.to_owned(),
            target_chain: vec![
                ScopeRef {
                    kind: ScopeKind::Tenant as i32,
                    id: TenantId::parse_text(TENANT).unwrap().as_bytes().to_vec(),
                },
                ScopeRef {
                    kind: ScopeKind::Namespace as i32,
                    id: NamespaceId::parse_text(NS).unwrap().as_bytes().to_vec(),
                },
            ],
            deadline_unix_ms: nv_stx_mgmt_api::dispatch::DEADLINE_NO_WALL_CLOCK,
            body: json!({"issuer_key": fast::hex(issuer_key)})
                .to_string()
                .into_bytes(),
            ..Default::default()
        });
        let ids =
            DispatchIds::new(ReconcileRef::Operation { operation_id: 4 }, [0x4C; 32]).unwrap();
        let reply = p
            .mgmt
            .dispatch(0, 1, &route, Duration::from_secs(5), &ids)
            .expect("dispatch");
        if !reply.status.is_empty() {
            return (reply.status, None);
        }
        let answer =
            nv_stx_mgmt_api::dispatch::decode_response(&reply.body).expect("a DispatchResponse");
        assert_eq!(answer.status, 200);
        (
            String::new(),
            Some(serde_json::from_slice(&answer.body).expect("JSON")),
        )
    }

    fn unhex_n<const N: usize>(v: &Value) -> [u8; N] {
        let b = fast::unhex(v.as_str().expect("hex text")).expect("hex");
        <[u8; N]>::try_from(b.as_slice()).expect("length")
    }

    /// A free loopback UDP port (bound, read and released; the provider binds it next).
    fn free_port() -> u16 {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    /// The test's own retry note on its stderr, so a retried run is visible in the train log (test tooling, SEAM-01
    /// §3.11).
    #[allow(clippy::print_stderr)]
    fn report_retry(line: &str) {
        eprintln!("{line}");
    }

    /// ALLOW: with an address the shipped build binds the fast listener; the sessions route answers what the agent
    /// signs into a ticket (no `ERR_FEATURE_DISABLED`), and a native client presenting that ticket gets hello-ack.
    #[tokio::test]
    async fn the_default_build_with_an_address_answers_sessions_and_admits_the_ticket() {
        // Harness workaround: `free_port` releases its port before the provider binds it, so another process can take
        // it in between. Only that lost race (route disabled AND the provider's stderr says its bind found the
        // address in use) is retried on a fresh port; any other failure fails at once.
        const ATTEMPTS: u32 = 3;
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let issuer =
            Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref())
                .unwrap();
        let mut attempt = 1;
        let (port, _provider, doc) = loop {
            let port = free_port();
            let mut p = start(&format!("allow{attempt}"), &format!("127.0.0.1:{port}"));
            let (status, doc) = sessions(&mut p, issuer.public_key().as_ref());
            if status.is_empty() {
                break (port, p, doc);
            }
            let err = p.kill_and_stderr();
            let lost_race = (status == "ERR_FEATURE_DISABLED")
                .then(|| {
                    err.lines().find(|l| {
                        l.contains("fast listener not bound")
                            && (l.contains("Address already in use") || l.contains("os error 98"))
                    })
                })
                .flatten();
            assert!(
                lost_race.is_some() && attempt < ATTEMPTS,
                "the sessions route is served: status {status:?} on 127.0.0.1:{port} \
                 (attempt {attempt}/{ATTEMPTS}); provider stderr:\n{err}"
            );
            report_retry(&format!(
                "attempt {attempt}/{ATTEMPTS}: port 127.0.0.1:{port} was taken before the provider bound it, \
                 retrying on a fresh port: {}",
                lost_race.unwrap_or_default()
            ));
            attempt += 1;
        };
        let doc = doc.unwrap();
        assert_eq!(
            doc["url"],
            format!("https://127.0.0.1:{port}{}", fast::URL_PATH)
        );
        assert_eq!(doc["fast_source"], "none");
        // the ticket the agent would sign from this answer
        let now: u64 = doc["now_ns"].as_str().unwrap().parse().unwrap();
        let payload = TicketPayload {
            ticket_id: [5; 16],
            key_id: fast::key_id(&issuer.public_key().as_ref().try_into().unwrap()),
            principal: PrincipalId::parse_text(PRINCIPAL).unwrap(),
            tenant: TenantId::parse_text(TENANT).unwrap(),
            namespace: NamespaceId::parse_text(NS).unwrap(),
            publisher_id: unhex_n(&doc["publisher_id"]),
            publisher_boot: unhex_n(&doc["publisher_boot"]),
            endpoint_digest: unhex_n(&doc["endpoint_digest"]),
            not_before: now,
            expires: now + fast::TICKET_LIFETIME_NS,
        };
        let bytes = payload.to_bytes();
        let ticket =
            fast::encode_ticket(&bytes, issuer.sign(&fast::signing_input(&bytes)).as_ref());
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let s = connect(addr, payload.endpoint_digest, false).await;
        let o = run(&s, Some(hello(&ticket)), Duration::from_millis(300)).await;
        let ack = o.ack.expect("hello-ack from the real binary");
        assert_eq!(ack["type"], "hello-ack");
        assert_eq!(ack["fast_source"], "none");
        assert_eq!(ack["publisher_boot"], doc["publisher_boot"]);
        s.close(0, b"done");
    }

    /// DENY: a wildcard address is refused at start: no listener, the sessions route answers `ERR_FEATURE_DISABLED`,
    /// the process keeps serving, and its stderr names the variable and the rule, never the value.
    #[tokio::test]
    async fn a_wildcard_address_is_refused_at_start_and_the_route_is_disabled() {
        for (tag, wild) in [
            ("v4", "0.0.0.0"),
            ("v4p", "0.0.0.0:7446"),
            ("v6", "[::]:7446"),
        ] {
            let mut p = start(tag, wild);
            let (status, doc) = sessions(&mut p, &[7; 32]);
            assert_eq!(status, "ERR_FEATURE_DISABLED", "{wild}: {doc:?}");
            assert!(
                p.child.try_wait().unwrap().is_none(),
                "{wild}: still serving"
            );
            let _ = p.child.kill();
            let _ = p.child.wait();
            let mut err = String::new();
            std::io::Read::read_to_string(&mut p.child.stderr.take().unwrap(), &mut err).unwrap();
            assert!(
                err.contains(
                    "fast listener not bound: NVSTX_CP020_FAST_ADDR: must name an explicit address"
                ),
                "{wild}: {err}"
            );
            assert!(
                !err.contains(wild),
                "{wild}: the value is never printed: {err}"
            );
        }
    }
}
