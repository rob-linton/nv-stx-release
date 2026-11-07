//! S1.9 C1b-1, end to end over loopback TLS: the console end of the `nvcc/1` channel (SEAM-23 §3.8 OD-CON-02, §3.9,
//! §3.10; owner rulings R-C3, R-C4, R-C5, R-C7, R-C8). The card is an in-test h2 client (h2 + tokio-rustls, ALPN `h2`)
//! whose client certificate is a real management credential (`issue_mgmt_credential` through the console's issuer)
//! over an `MK` in a temp file key store; the TLS signature is the key store's, the key never leaves it.
//!
//! - ALLOW: `200` with the channel content type; HELLO → HELLO_ACK (fresh session ID and renew nonce, the injected
//!   heartbeat, this console, the binding generation echoed, credential status 0); the card's PING gets its PONG and
//!   the console's PING arrives; the registered-devices views show `connected` with the session ID, then
//!   `disconnected` after the card closes.
//! - DENY, each paired with the ALLOW above on the same device (authn and keys):
//!   - no client certificate: 401 `ID_CERT_CHAIN_INVALID`;
//!   - a credential from another CA key (same console ID, so the same CA subject): the TLS handshake fails, no `200`;
//!   - another registered node's credential on this device's route: 403 `ID_ROLE_MISMATCH`;
//!   - a stale `nv-stx-binding-generation` header: 409 `CON_BINDING_STALE`;
//!   - a HELLO with another binding ID than the one the first session pinned: `SESSION_ERROR(CON_BINDING_STALE)`;
//!   - a removed device: 409 `CON_CREDENTIAL_REVOKED` (its registry status);
//!   - any other request over h2: the concealed 404.
//! - Supersede: a second session of the device sends the first `GOAWAY(CON_SESSION_SUPERSEDED)`; the view names the
//!   second session.
//! - R-C7: a card that never answers is closed after 3 × the (injected) heartbeat; the view is `disconnected`.
//!
//! HTTP/1.1 is unchanged: the existing console tests run over the same listener.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use nv_stx_auth::local::PasswordPolicy;
use nv_stx_console_proto::binding::ConsoleRole;
use nv_stx_console_proto::frame::{FrameHeader, FrameType, HARD_MAX_FRAME_BODY, HEADER_LEN};
use nv_stx_console_proto::hello::{
    ChannelLimits, CredentialStatus, FeatureSet, Hello, HelloAck, ModeCode, ProcessInstance,
    Readiness, feature,
};
use nv_stx_console_proto::session::{GoAway, SessionError};
use nv_stx_errors::{ErrorCode, con};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::node::MK_KEY_NAME;
use nv_stx_identity::tls::mgmt::KeyStoreTlsKey;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{ConsoleBindingId, ConsoleId, NodeId};
use rustls::client::ResolvesClientCert;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{SignatureScheme, SupportedProtocolVersion};

use super::{PASSWORD, ask, client, login};
use crate::api::Console;
use crate::api::channel::{
    BINDING_GENERATION_HEADER, CHANNEL_CONTENT_TYPE, CREDENTIAL_GENERATION_HEADER,
};
use crate::api::issuer::Issuer;
use crate::store::tests::scratch;
use crate::{TLS_CERT_FILE, init, prepare};

/// The injected heartbeat of the session tests: milliseconds, so R-C7 runs in well under a second.
const HB_MS: u64 = 60;
const BINDING: [u8; 16] = [0x33; 16];
const OTHER_BINDING: [u8; 16] = [0x34; 16];

/// The card's TLS client identity: its credential chain over `MK` in its key store.
#[derive(Debug)]
struct Credential(Arc<CertifiedKey>);

impl ResolvesClientCert for Credential {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
    fn has_certs(&self) -> bool {
        true
    }
}

/// A card: its node, `MK` in a temp file key store, and the chain the console issued it.
struct Card {
    node: NodeId,
    keys: Arc<dyn ServiceKeyStore + Send + Sync>,
    spki: Vec<u8>,
    chain: Vec<CertificateDer<'static>>,
}

impl Card {
    fn new(console: &Console, tag: u8, g: u64) -> Self {
        let keys: Arc<dyn ServiceKeyStore + Send + Sync> = Arc::new(
            FileKeyStore::create(scratch(&format!("chan-mk-{tag}")).join("keys")).unwrap(),
        );
        let spki = keys.generate(MK_KEY_NAME).unwrap();
        let node = NodeId::from_bytes([tag; 16]).unwrap();
        let chain = console.register_for_test(&node, &spki, g);
        Self {
            node,
            keys,
            spki,
            chain,
        }
    }

    fn certified(&self, chain: Vec<CertificateDer<'static>>) -> Option<Arc<CertifiedKey>> {
        let key = KeyStoreTlsKey::new(Arc::clone(&self.keys), MK_KEY_NAME).unwrap();
        Some(Arc::new(CertifiedKey::new(chain, Arc::new(key))))
    }
}

/// The h2 client config: the console's pinned leaf as the root, ALPN exactly `h2`, no resumption, and `cred` as the
/// client certificate (none when `None`).
fn h2_client(server_cert: &[u8], cred: Option<Arc<CertifiedKey>>) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(server_cert.to_vec()))
        .unwrap();
    let versions: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
    let b = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(versions)
    .unwrap()
    .with_root_certificates(roots);
    let mut cfg = match cred {
        Some(c) => b.with_client_cert_resolver(Arc::new(Credential(c))),
        None => b.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

fn hello(card: &Card, console_id: ConsoleId, g: u64, binding: [u8; 16]) -> Hello {
    Hello {
        proto_minor: 0,
        features_required: FeatureSet::EMPTY.with(feature::CHANNEL_CORE),
        features_supported: FeatureSet::EMPTY.with(feature::CHANNEL_CORE),
        node_id: card.node,
        binding_id: ConsoleBindingId::from_bytes(binding).unwrap(),
        console_id,
        binding_generation: NonZeroU64::new(g).unwrap(),
        credential_generation: NonZeroU64::MIN,
        delegation_revision: 1,
        key_epoch: 1,
        mode: ModeCode::Production,
        development_epoch: NonZeroU64::MIN,
        process: ProcessInstance {
            boot_id: [9; 16],
            start_counter: 1,
        },
        loaded_core: ArtifactDigest::from_cbe([1; 32]),
        core_generation: 1,
        journal_high_seq: 0,
        capabilities_digest: [2; 32],
        inventory_revision: 0,
        readiness: Readiness {
            management_ready: true,
            data_ready: false,
            roles: Vec::new(),
        },
        pending_operations: Vec::new(),
        resume: None,
        limits_offer: ChannelLimits::DEFAULT,
        desired_state_revision_seen: None,
        critical_keys: Vec::new(),
    }
}

fn frame(t: FrameType, body: &[u8]) -> Bytes {
    let h = FrameHeader {
        frame_type: t,
        flags: 0,
        stream_id: 0,
        body_len: u32::try_from(body.len()).unwrap(),
    };
    let mut out = h.to_bytes().to_vec();
    out.extend_from_slice(body);
    Bytes::from(out)
}

/// The card's open channel: the request body it writes and the response body it reads.
struct Session {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    buf: Vec<u8>,
}

impl Session {
    fn send(&mut self, t: FrameType, body: &[u8]) {
        self.send.send_data(frame(t, body), false).unwrap();
    }

    /// The next frame from the console, or `None` when the console ended the body or reset the stream.
    async fn next(&mut self) -> Option<(FrameHeader, Vec<u8>)> {
        loop {
            if self.buf.len() >= HEADER_LEN {
                let mut h = [0u8; HEADER_LEN];
                h.copy_from_slice(&self.buf[..HEADER_LEN]);
                let h = FrameHeader::decode(&h, HARD_MAX_FRAME_BODY).unwrap();
                let end = HEADER_LEN + h.body_len as usize;
                if self.buf.len() >= end {
                    let body = self.buf[HEADER_LEN..end].to_vec();
                    self.buf.drain(..end);
                    return Some((h, body));
                }
            }
            let chunk = self.recv.data().await?.ok()?;
            let _ = self.recv.flow_control().release_capacity(chunk.len());
            self.buf.extend_from_slice(&chunk);
        }
    }

    /// The next frame that is not the console's PING (answered with its PONG on the way).
    async fn next_non_ping(&mut self) -> Option<(FrameHeader, Vec<u8>)> {
        loop {
            let (h, b) = self.next().await?;
            if h.frame_type == FrameType::Ping {
                self.send(FrameType::Pong, &b);
                continue;
            }
            return Some((h, b));
        }
    }
}

/// What [`open_path`] got: the status, the session on a 200, else the response body.
type Opened = Result<(u16, Option<Session>, String), String>;

/// Opens `POST /v1/system/registered-devices/{device}/channel`; the status, and the session on a 200. `Err` names the
/// stage when no TLS or h2 session (or no response) was established.
async fn open(c: &tokio_rustls::TlsConnector, addr: SocketAddr, device: &NodeId, g: u64) -> Opened {
    open_path(
        c,
        addr,
        "POST",
        &format!("/v1/system/registered-devices/{}/channel", device.to_text()),
        g,
    )
    .await
}

async fn open_path(
    c: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
    method: &str,
    path: &str,
    g: u64,
) -> Opened {
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let tls = c
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .map_err(|e| format!("tls: {e}"))?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (h2c, conn) = h2::client::handshake(tls)
        .await
        .map_err(|e| format!("h2 handshake: {e:?}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut h2c = h2c.ready().await.map_err(|e| format!("h2 ready: {e:?}"))?;
    let req = http::Request::builder()
        .method(method)
        .uri(format!("https://localhost:{}{path}", addr.port()))
        .header("content-type", CHANNEL_CONTENT_TYPE)
        .header(BINDING_GENERATION_HEADER, g.to_string())
        .header(CREDENTIAL_GENERATION_HEADER, "1")
        .body(())
        .unwrap();
    let (resp, send) = h2c
        .send_request(req, false)
        .map_err(|e| format!("h2 send_request: {e:?}"))?;
    let resp = tokio::time::timeout(Duration::from_secs(5), resp)
        .await
        .map_err(|_| "no response in 5 s".to_owned())?
        .map_err(|e| format!("h2 response: {e:?}"))?;
    let status = resp.status().as_u16();
    let ct = resp
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let recv = resp.into_body();
    let mut s = Session {
        send,
        recv,
        buf: Vec::new(),
    };
    if status == 200 {
        return Ok((status, Some(s), ct));
    }
    let mut body = Vec::new();
    while let Some(Ok(chunk)) = s.recv.data().await {
        body.extend_from_slice(&chunk);
    }
    Ok((status, None, String::from_utf8(body).unwrap()))
}

/// The problem document's `detail_code` ("" when concealed); anything that is not a problem document comes back as
/// `not a problem: <text>`, so a status assertion names what was served.
fn detail_code(problem: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(problem) {
        Ok(v) => v["detail_code"].as_str().unwrap_or_default().to_owned(),
        Err(_) => format!("not a problem: {problem}"),
    }
}

fn code_of(code: ErrorCode) -> u32 {
    code.get()
}

/// HELLO, then the HELLO_ACK.
async fn handshake(s: &mut Session, h: &Hello) -> HelloAck {
    s.send(FrameType::Hello, &h.encode().unwrap());
    let (fh, body) = s.next_non_ping().await.expect("HELLO_ACK");
    assert_eq!(fh.frame_type, FrameType::HelloAck);
    HelloAck::decode(&body).unwrap()
}

/// The device's registered-devices item and the collection entry, over HTTP/1.1 with a console session.
async fn views(
    http: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
    token: &str,
    node: &NodeId,
) -> (serde_json::Value, serde_json::Value) {
    let get = |p: String| {
        format!("GET {p} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\r\n")
    };
    let (st, item) = ask(
        http,
        addr,
        get(format!("/v1/system/registered-devices/{}", node.to_text())),
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "{item}");
    let (st, list) = ask(http, addr, get("/v1/system/registered-devices".into()))
        .await
        .unwrap();
    assert_eq!(st, 200, "{list}");
    let list: serde_json::Value = serde_json::from_str(&list).unwrap();
    let entry = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["node_id"] == node.to_text().as_str())
        .unwrap()
        .clone();
    (serde_json::from_str(&item).unwrap(), entry)
}

/// Waits up to 3 s for the item view's channel state to be `state`.
async fn await_state(
    http: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
    token: &str,
    node: &NodeId,
    state: &str,
) -> serde_json::Value {
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        let (item, entry) = views(http, addr, token, node).await;
        if item["channel"]["state"] == state && entry["channel"] == item["channel"] {
            return item;
        }
        assert!(Instant::now() < until, "channel never {state}: {item}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

struct Bed {
    addr: SocketAddr,
    console: Arc<Console>,
    console_id: ConsoleId,
    server_cert: Vec<u8>,
    http: tokio_rustls::TlsConnector,
    token: String,
    _server: tokio::task::JoinHandle<()>,
}

async fn bed(name: &str) -> Bed {
    let d = scratch(name);
    let (console_id, _) =
        init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (console, cfg) = prepare(&d, addr, None, PasswordPolicy::FLOOR).unwrap();
    console.channels.set_heartbeat_ms(HB_MS);
    let server = tokio::spawn(crate::api::serve(
        listener,
        tokio_rustls::TlsAcceptor::from(cfg),
        Arc::clone(&console),
    ));
    let server_cert = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
    let http = client(&server_cert, &[&rustls::version::TLS13]);
    let (st, body) = ask(&http, addr, login("root-admin", PASSWORD))
        .await
        .unwrap();
    assert_eq!(st, 201, "{body}");
    let token = serde_json::from_str::<serde_json::Value>(&body).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    Bed {
        addr,
        console,
        console_id,
        server_cert,
        http,
        token,
        _server: server,
    }
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn channel_allow_and_paired_authn_denies() {
    rt().block_on(async {
        let b = bed("chan-allow").await;
        let g = 3;
        let card = Card::new(&b.console, 0x41, g);
        let c = h2_client(&b.server_cert, card.certified(card.chain.clone()));

        // ALLOW: 200 with the channel content type
        let (st, s, ct) = open(&c, b.addr, &card.node, g).await.expect("h2 session");
        assert_eq!(st, 200);
        assert_eq!(ct, CHANNEL_CONTENT_TYPE);
        let mut s = s.unwrap();
        // HELLO -> HELLO_ACK
        let ack = handshake(&mut s, &hello(&card, b.console_id, g, BINDING)).await;
        assert_eq!(ack.console_id, b.console_id);
        assert_eq!(ack.console_role, ConsoleRole::Pdk);
        assert_eq!(ack.binding_generation.get(), g);
        assert_eq!(ack.credential_status, CredentialStatus::Ok);
        assert_eq!(ack.heartbeat_ms.get(), HB_MS);
        assert!(ack.features_required.is_empty());
        assert_ne!(ack.renew_nonce, [0u8; 32]);
        // PING -> PONG with the same 8 bytes
        s.send(FrameType::Ping, b"card-png");
        let (fh, body) = s.next_non_ping().await.expect("PONG");
        assert_eq!(
            (fh.frame_type, body.as_slice()),
            (FrameType::Pong, &b"card-png"[..])
        );
        // and the console pings within a heartbeat or two
        let (fh, body) = tokio::time::timeout(Duration::from_secs(2), s.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((fh.frame_type, body.len()), (FrameType::Ping, 8));
        s.send(FrameType::Pong, &body);
        // R-C8: the views show the session
        let v = await_state(&b.http, b.addr, &b.token, &card.node, "connected").await;
        assert_eq!(
            v["channel"]["session_id"],
            ack.session_id.to_text().as_str()
        );
        assert!(v["channel"]["connected_at"].is_string(), "{v}");
        // the card closes: the views show disconnected, with no session
        s.send.send_data(Bytes::new(), true).unwrap();
        let v = await_state(&b.http, b.addr, &b.token, &card.node, "disconnected").await;
        assert!(v["channel"].get("session_id").is_none(), "{v}");
        drop(s);

        // DENY: no client certificate on the channel route is 401
        let none = h2_client(&b.server_cert, None);
        let (st, _, body) = open(&none, b.addr, &card.node, g)
            .await
            .expect("h2 session");
        assert_eq!(
            (st, detail_code(&body).as_str()),
            (401, "ID_CERT_CHAIN_INVALID")
        );

        // DENY: a credential from another CA key, under the same console ID (so the same CA subject), never gets
        // a 200: the handshake fails
        let other_keys: Arc<dyn ServiceKeyStore + Send + Sync> =
            Arc::new(FileKeyStore::create(scratch("chan-other-ca").join("keys")).unwrap());
        let now_s = b.console.wall_s_for_test();
        let other = Issuer::open(other_keys, b.console_id, now_s, false).unwrap();
        let forged = other
            .issue(&card.spki, "localhost", &card.node, g, now_s)
            .unwrap();
        let fc = h2_client(&b.server_cert, card.certified(forged.chain.clone()));
        let refused = open(&fc, b.addr, &card.node, g).await;
        assert!(
            refused.is_err(),
            "a credential from another CA key was served: {:?}",
            refused.map(|(st, _, body)| (st, body))
        );

        // DENY: another registered node's credential on this device's route is 403
        let other_card = Card::new(&b.console, 0x42, 1);
        let oc = h2_client(
            &b.server_cert,
            other_card.certified(other_card.chain.clone()),
        );
        let (st, _, body) = open(&oc, b.addr, &card.node, g).await.expect("h2 session");
        assert_eq!((st, detail_code(&body).as_str()), (403, "ID_ROLE_MISMATCH"));
        // ... while that card's own route admits it (the paired positive of the same credential)
        let (st, _, _) = open(&oc, b.addr, &other_card.node, 1).await.unwrap();
        assert_eq!(st, 200);

        // DENY: a stale binding generation header is 409
        let (st, _, body) = open(&c, b.addr, &card.node, g - 1)
            .await
            .expect("h2 session");
        assert_eq!(
            (st, detail_code(&body).as_str()),
            (409, "CON_BINDING_STALE")
        );

        // DENY: a HELLO with another binding ID than the pinned one is SESSION_ERROR(CON_BINDING_STALE)
        let (st, s, _) = open(&c, b.addr, &card.node, g).await.unwrap();
        assert_eq!(st, 200);
        let mut s = s.unwrap();
        s.send(
            FrameType::Hello,
            &hello(&card, b.console_id, g, OTHER_BINDING)
                .encode()
                .unwrap(),
        );
        let (fh, body) = s.next_non_ping().await.expect("SESSION_ERROR");
        assert_eq!(fh.frame_type, FrameType::SessionError);
        let e = SessionError::decode(&body).unwrap();
        assert_eq!(e.status.code, code_of(con::CON_BINDING_STALE));
        assert_eq!(e.detail, "CON_BINDING_STALE");
        assert!(
            s.next().await.is_none(),
            "the console closes after SESSION_ERROR"
        );

        // DENY: any other request over h2 is the concealed 404, with or without a credential
        for conn in [&c, &none] {
            let (st, _, body) = open_path(conn, b.addr, "GET", "/v1/me", g).await.unwrap();
            assert_eq!((st, detail_code(&body).as_str()), (404, ""), "{body}");
        }

        // DENY: a removed device keeps no channel
        b.console.remove_for_test(&card.node);
        let (st, _, body) = open(&c, b.addr, &card.node, g).await.expect("h2 session");
        assert_eq!(
            (st, detail_code(&body).as_str()),
            (409, "CON_CREDENTIAL_REVOKED")
        );
    });
}

#[test]
fn channel_a_second_session_supersedes_the_first_with_goaway() {
    rt().block_on(async {
        let b = bed("chan-supersede").await;
        let card = Card::new(&b.console, 0x51, 1);
        let c = h2_client(&b.server_cert, card.certified(card.chain.clone()));
        let (_, s1, _) = open(&c, b.addr, &card.node, 1).await.unwrap();
        let mut s1 = s1.unwrap();
        let first = handshake(&mut s1, &hello(&card, b.console_id, 1, BINDING)).await;
        let v = await_state(&b.http, b.addr, &b.token, &card.node, "connected").await;
        assert_eq!(
            v["channel"]["session_id"],
            first.session_id.to_text().as_str()
        );

        let (_, s2, _) = open(&c, b.addr, &card.node, 1).await.unwrap();
        let mut s2 = s2.unwrap();
        let second = handshake(&mut s2, &hello(&card, b.console_id, 1, BINDING)).await;
        assert_ne!(second.session_id, first.session_id);
        // the first session is told to go away
        let (fh, body) = tokio::time::timeout(Duration::from_secs(2), s1.next_non_ping())
            .await
            .unwrap()
            .expect("GOAWAY");
        assert_eq!(fh.frame_type, FrameType::GoAway);
        assert_eq!(
            GoAway::decode(&body).unwrap().reason,
            code_of(con::CON_SESSION_SUPERSEDED)
        );
        // and the view names the second session, which stays up
        let v = await_state(&b.http, b.addr, &b.token, &card.node, "connected").await;
        assert_eq!(
            v["channel"]["session_id"],
            second.session_id.to_text().as_str()
        );
        s2.send(FrameType::Ping, b"still-up");
        let (fh, _) = s2.next_non_ping().await.expect("PONG");
        assert_eq!(fh.frame_type, FrameType::Pong);
    });
}

#[test]
fn channel_a_silent_card_is_closed_after_three_heartbeats() {
    rt().block_on(async {
        let b = bed("chan-silent").await;
        let card = Card::new(&b.console, 0x61, 1);
        let c = h2_client(&b.server_cert, card.certified(card.chain.clone()));
        let (_, s, _) = open(&c, b.addr, &card.node, 1).await.unwrap();
        let mut s = s.unwrap();
        let t0 = Instant::now();
        handshake(&mut s, &hello(&card, b.console_id, 1, BINDING)).await;
        await_state(&b.http, b.addr, &b.token, &card.node, "connected").await;
        // the card never answers a PING again: read until the console ends the stream
        let mut pings = 0;
        let ended = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some((h, _)) = s.next().await {
                if h.frame_type == FrameType::Ping {
                    pings += 1;
                }
            }
        })
        .await;
        assert!(ended.is_ok(), "the console never closed a silent card");
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(3 * HB_MS),
            "closed after {elapsed:?}, before 3 heartbeats"
        );
        assert!(pings >= 2, "{pings} pings before the close");
        await_state(&b.http, b.addr, &b.token, &card.node, "disconnected").await;
    });
}

/// A raw h2 connection to `addr` over `c`: the request handle (kept so the client never closes first) and the
/// connection task, which ends when the console closes the connection.
async fn raw_h2(
    c: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
) -> (h2::client::SendRequest<Bytes>, tokio::task::JoinHandle<()>) {
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let tls = c
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (h2c, conn) = h2::client::handshake(tls).await.unwrap();
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    (h2c, task)
}

/// Review HIGH-1 (C1b-1): an h2 connection with no admitted stream holds a `console.api` permit only until the
/// admission deadline, and a refusal before any admission ends its connection at once; an admitted session returns
/// its permit and outlives the deadline (the paired allow).
#[test]
fn channel_an_unadmitted_connection_is_closed_and_an_admitted_session_outlives_the_deadline() {
    rt().block_on(async {
        let b = bed("chan-admit").await;
        b.console.channels.set_heartbeat_ms(5_000);
        let anon = h2_client(&b.server_cert, None);

        // DENY: an idle unauthenticated h2 connection (preface and SETTINGS, no request) is closed at the deadline
        b.console.channels.set_admit_ms(400);
        let (idle, task) = raw_h2(&anon, b.addr).await;
        let closed = tokio::time::timeout(Duration::from_secs(3), task).await;
        assert!(
            closed.is_ok(),
            "an idle unauthenticated h2 connection outlived the deadline"
        );
        drop(idle);

        // DENY: a refused request (no client certificate: 401) ends its connection well inside a long deadline
        b.console.channels.set_admit_ms(30_000);
        let (h2c, task) = raw_h2(&anon, b.addr).await;
        let mut h2c = h2c.ready().await.unwrap();
        let card = Card::new(&b.console, 0x71, 1);
        let req = http::Request::builder()
            .method("POST")
            .uri(format!(
                "https://localhost:{}/v1/system/registered-devices/{}/channel",
                b.addr.port(),
                card.node.to_text()
            ))
            .header("content-type", CHANNEL_CONTENT_TYPE)
            .header(BINDING_GENERATION_HEADER, "1")
            .header(CREDENTIAL_GENERATION_HEADER, "1")
            .body(())
            .unwrap();
        let (resp, _) = h2c.send_request(req, true).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), resp)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);
        let closed = tokio::time::timeout(Duration::from_secs(3), task).await;
        assert!(closed.is_ok(), "a refused connection stayed open");
        drop(h2c);

        // ALLOW: an admitted session is still served after the deadline has passed
        b.console.channels.set_admit_ms(1_500);
        let c = h2_client(&b.server_cert, card.certified(card.chain.clone()));
        let (st, s, _) = open(&c, b.addr, &card.node, 1).await.expect("h2 session");
        assert_eq!(st, 200);
        let mut s = s.unwrap();
        handshake(&mut s, &hello(&card, b.console_id, 1, BINDING)).await;
        tokio::time::sleep(Duration::from_millis(3_000)).await;
        s.send(FrameType::Ping, b"post-ddl");
        let (fh, body) = tokio::time::timeout(Duration::from_secs(2), s.next_non_ping())
            .await
            .unwrap()
            .expect("PONG after the deadline");
        assert_eq!(
            (fh.frame_type, body.as_slice()),
            (FrameType::Pong, &b"post-ddl"[..])
        );
        await_state(&b.http, b.addr, &b.token, &card.node, "connected").await;
    });
}
