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
//! - S1.9 C2b, credential renewal (SEAM-23 §3.6.1, §3.6.2; owner rulings RN-2..RN-6): ALLOW renew → 200 at
//!   generation 2 under the console CA (same MK and SAN), the views at generation 2, the new chain admitted; the RN-6
//!   window (amended) admits the old leaf until the first new-generation session or the old leaf's notAfter, then 409;
//!   RN-9 pins the presented leaf (old leaf + header 2, new leaf + header 1: 409, paired with the ALLOWs); the RN-5
//!   retry replays the stored chain; DENY wrong nonce, replayed nonce, another key's or another generation's
//!   `pop_sig`, another target, a stale generation and `con.key.rotate`, each persisting nothing; a REQUEST before
//!   `HELLO_ACK`, on an odd or a reused stream ID, is `SESSION_ERROR`, then close.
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
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::binding::ConsoleRole;
use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelOp, ChannelRequest, ChannelResponse, DELEGATION_UPDATE_OP,
    DelegationAnswer, DelegationUpdate, RENEW_OP, RENEW_TTL_MS, RenewRequest, RenewResponse,
};
use nv_stx_console_proto::frame::{
    FLAG_END_STREAM, FrameHeader, FrameType, HARD_MAX_FRAME_BODY, HEADER_LEN,
};
use nv_stx_console_proto::hello::{
    ChannelLimits, CredentialStatus, FeatureSet, Hello, HelloAck, ModeCode, ProcessInstance,
    Readiness, feature,
};
use nv_stx_console_proto::session::{GoAway, SessionError};
use nv_stx_errors::map::rpc::ErrorStatus;
use nv_stx_errors::{ErrorCode, con, err, id};
use nv_stx_identity::cert::{check_mgmt_credential, renew_digest, renew_operation_key};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::node::MK_KEY_NAME;
use nv_stx_identity::tls::mgmt::KeyStoreTlsKey;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{ConsoleBindingId, ConsoleId, NodeId, RequestId};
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

/// The heartbeat of session tests that read the views while the card is silent: the console closes a card silent for
/// 3 heartbeats, and at `HB_MS` (180 ms) a slow view request on a loaded builder saw the session already closed
/// ("channel never connected" with the view `disconnected`). R-C7 itself is tested at `HB_MS`.
const VIEW_HB_MS: u64 = 2_000;
pub(super) const BINDING: [u8; 16] = [0x33; 16];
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
pub(super) struct Card {
    pub(super) node: NodeId,
    keys: Arc<dyn ServiceKeyStore + Send + Sync>,
    spki: Vec<u8>,
    pub(super) chain: Vec<CertificateDer<'static>>,
}

impl Card {
    pub(super) fn new(console: &Console, tag: u8, g: u64) -> Self {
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

    pub(super) fn certified(
        &self,
        chain: Vec<CertificateDer<'static>>,
    ) -> Option<Arc<CertifiedKey>> {
        let key = KeyStoreTlsKey::new(Arc::clone(&self.keys), MK_KEY_NAME).unwrap();
        Some(Arc::new(CertifiedKey::new(chain, Arc::new(key))))
    }
}

/// The h2 client config: the console's pinned leaf as the root, ALPN exactly `h2`, no resumption, and `cred` as the
/// client certificate (none when `None`).
pub(super) fn h2_client(
    server_cert: &[u8],
    cred: Option<Arc<CertifiedKey>>,
) -> tokio_rustls::TlsConnector {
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

pub(super) fn hello(card: &Card, console_id: ConsoleId, g: u64, binding: [u8; 16]) -> Hello {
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
            role_assignment: false,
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
pub(super) struct Session {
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

    /// Hands the session to its own task, which answers the console's PINGs as a live card does until
    /// [`Responder::stop`], so nothing the test task does, synchronous work included, makes the card silent to the
    /// console's R-C7 rule (flake u437, 19 Nov). The task stops early at the first frame that is not a PING, which it
    /// keeps for the next read, or at the end of the console's body.
    fn respond_to_pings(mut self) -> Responder {
        let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    // cancel-safe: a partly received frame stays in `buf` when the stop comes first
                    f = self.next() => match f {
                        Some((h, b)) if h.frame_type == FrameType::Ping => {
                            // a stream the console closed since is seen by the test's next read
                            let _ = self.send.send_data(frame(FrameType::Pong, &b), false);
                        }
                        Some((h, b)) => {
                            let mut held = h.to_bytes().to_vec();
                            held.extend_from_slice(&b);
                            held.append(&mut self.buf);
                            self.buf = held;
                            break;
                        }
                        None => break,
                    },
                }
            }
            self
        });
        Responder { stop, task }
    }
}

/// A [`Session`] whose console PINGs its own task answers ([`Session::respond_to_pings`]).
struct Responder {
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Session>,
}

impl Responder {
    /// The session back, with any frame the task stopped at still to be read.
    async fn stop(self) -> Session {
        let _ = self.stop.send(());
        self.task.await.expect("the PING responder")
    }
}

/// What [`open_path`] got: the status, the session on a 200, else the response body.
type Opened = Result<(u16, Option<Session>, String), String>;

/// Opens `POST /v1/system/registered-devices/{device}/channel`; the status, and the session on a 200. `Err` names the
/// stage when no TLS or h2 session (or no response) was established.
pub(super) async fn open(
    c: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
    device: &NodeId,
    g: u64,
) -> Opened {
    open_cg(c, addr, device, g, 1).await
}

/// [`open`] with the credential generation header `cg`.
async fn open_cg(
    c: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
    device: &NodeId,
    g: u64,
    cg: u64,
) -> Opened {
    open_path(
        c,
        addr,
        "POST",
        &format!("/v1/system/registered-devices/{}/channel", device.to_text()),
        g,
        cg,
    )
    .await
}

async fn open_path(
    c: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
    method: &str,
    path: &str,
    g: u64,
    cg: u64,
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
        .header(CREDENTIAL_GENERATION_HEADER, cg.to_string())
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
pub(super) async fn handshake(s: &mut Session, h: &Hello) -> HelloAck {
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

/// Polls (every 20 ms) for the item view's channel state to be `state`, for at most 30 s. The deadline only bounds a
/// real failure: the condition returns as soon as it holds. A session test that waits here while its card is silent
/// sets `VIEW_HB_MS`, or the console may close the card before the first view answers.
async fn await_state(
    http: &tokio_rustls::TlsConnector,
    addr: SocketAddr,
    token: &str,
    node: &NodeId,
    state: &str,
) -> serde_json::Value {
    let until = Instant::now() + Duration::from_secs(30);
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
    bed_at(&scratch(name), None).await
}

/// A console serving the state directory `d`: a new one (`init`) when `id` is `None`, else a restart of the console
/// `id` already initialized there (the same store, keys and certificate).
async fn bed_at(d: &std::path::Path, id: Option<ConsoleId>) -> Bed {
    let console_id = match id {
        Some(id) => id,
        None => {
            init(d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR)
                .unwrap()
                .0
        }
    };
    let d = d.to_path_buf();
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

/// WP-D1-01 T6a (nv-stx3's ruling): ALLOW a PDK console enables channel.dev for a card that offers it, and drops a bit
/// it does not know; DENY a production-role console enables channel.core only, and refuses a card that requires
/// channel.dev (`ERR_UNKNOWN_REQUIRED_CAPABILITY`).
#[test]
fn channel_dev_is_enabled_only_when_the_card_offers_it_and_only_by_a_pdk_console() {
    use crate::api::channel::{enabled, supported};
    let core = FeatureSet::EMPTY.with(feature::CHANNEL_CORE);
    let dev = core.with(feature::CHANNEL_DEV);
    rt().block_on(async {
        let b = bed("chan-dev").await;
        let g = 3;
        let card = Card::new(&b.console, 0x46, g);
        let c = h2_client(&b.server_cert, card.certified(card.chain.clone()));
        let (st, s, _) = open(&c, b.addr, &card.node, g).await.expect("h2 session");
        assert_eq!(st, 200);
        let mut s = s.unwrap();
        let mut h = hello(&card, b.console_id, g, BINDING);
        h.features_supported = dev.with(9);
        let ack = handshake(&mut s, &h).await;
        assert_eq!(ack.console_role, ConsoleRole::Pdk);
        assert_eq!(ack.features_enabled, Some(dev));
    });
    // the production role's offer and answer (role byte 0): channel.core (and, since T5, receipts) without channel.dev
    let receipts = feature::CHANNEL_DESIRED_STATE_RECEIPT;
    assert_eq!(supported(crate::store::ROLE_PDK), dev.with(receipts));
    assert_eq!(supported(0), core.with(receipts));
    assert_eq!(enabled(dev.with(9), 0), core);
    assert!(!dev.unknown_in(supported(0)).is_empty());
    // WP-D1-01 T5: channel.desired-state-receipt is enabled, in both roles, only when the card offers it
    assert_eq!(enabled(core.with(receipts), 0), core.with(receipts));
    assert_eq!(
        enabled(dev.with(receipts), crate::store::ROLE_PDK),
        dev.with(receipts)
    );
    assert_eq!(enabled(core, crate::store::ROLE_PDK), core);
}

#[test]
fn channel_allow_and_paired_authn_denies() {
    rt().block_on(async {
        let b = bed("chan-allow").await;
        b.console.channels.set_heartbeat_ms(VIEW_HB_MS);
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
        assert_eq!(ack.heartbeat_ms.get(), VIEW_HB_MS);
        assert!(ack.features_required.is_empty());
        // T6a: key 12, the card's offer (channel.core) ∩ the console's
        assert_eq!(
            ack.features_enabled,
            Some(FeatureSet::EMPTY.with(feature::CHANNEL_CORE))
        );
        assert_ne!(ack.renew_nonce, [0u8; 32]);
        // PING -> PONG with the same 8 bytes
        s.send(FrameType::Ping, b"card-png");
        let (fh, body) = s.next_non_ping().await.expect("PONG");
        assert_eq!(
            (fh.frame_type, body.as_slice()),
            (FrameType::Pong, &b"card-png"[..])
        );
        // and the console pings within a heartbeat or two
        let ping_within = Duration::from_millis(2 * VIEW_HB_MS + 1_000);
        let (fh, body) = tokio::time::timeout(ping_within, s.next())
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
            let (st, _, body) = open_path(conn, b.addr, "GET", "/v1/me", g, 1)
                .await
                .unwrap();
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
        b.console.channels.set_heartbeat_ms(VIEW_HB_MS);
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

// ---- S1.9 C2b: credential renewal over the channel (SEAM-23 §3.6.1, §3.6.2; owner rulings RN-2..RN-6)

/// [`hello`] at credential generation `cg`.
fn hello_cg(card: &Card, console_id: ConsoleId, g: u64, binding: [u8; 16], cg: u64) -> Hello {
    Hello {
        credential_generation: NonZeroU64::new(cg).unwrap(),
        ..hello(card, console_id, g, binding)
    }
}

/// `MK`'s `pop_sig` over the renew digest of (`node`, `session`, `nonce`, `cg`), signed in `keys`.
fn pop(
    keys: &dyn ServiceKeyStore,
    node: &NodeId,
    session: &[u8; 16],
    nonce: &[u8; 32],
    cg: u64,
) -> Vec<u8> {
    keys.sign(
        MK_KEY_NAME,
        &renew_digest(node.as_bytes(), session, nonce, cg),
    )
    .unwrap()
}

/// The valid renew body of `card` in the session `ack` at (`g`, `cg`).
fn renew_body(card: &Card, ack: &HelloAck, g: u64, cg: u64) -> RenewRequest {
    RenewRequest {
        binding_generation: NonZeroU64::new(g).unwrap(),
        credential_generation: NonZeroU64::new(cg).unwrap(),
        key_epoch: 1,
        renew_nonce: ack.renew_nonce,
        pop_sig: pop(
            card.keys.as_ref(),
            &card.node,
            ack.session_id.as_bytes(),
            &ack.renew_nonce,
            cg,
        ),
        critical_keys: Vec::new(),
    }
}

/// The RN-2 envelope of `body` from `card`, request `seq`.
fn renew_envelope(card: &Card, seq: u64, body: &RenewRequest) -> ChannelRequest {
    let cg = body.credential_generation.get();
    ChannelRequest {
        request_id: RequestId::from_bytes([u8::try_from(seq).unwrap() | 0x80; 16]).unwrap(),
        seq: NonZeroU64::new(seq).unwrap(),
        target: card.node,
        binding_generation: body.binding_generation,
        credential_generation: body.credential_generation,
        delegation_revision: 1,
        action_group: ActionGroup::Observe,
        op: ChannelOp::Named(RENEW_OP.to_owned()),
        operation_key: Some(renew_operation_key(
            &ConsoleBindingId::from_bytes(BINDING).unwrap(),
            cg,
        )),
        expected_revision: None,
        headers: Vec::new(),
        ttl_ms: RENEW_TTL_MS,
        dev: None,
        body: BodyDescriptor::Inline(body.encode().unwrap()),
        critical_keys: Vec::new(),
    }
}

impl Session {
    /// A REQUEST frame of `body` on `stream`.
    fn request_raw(&mut self, stream: u64, body: &[u8]) {
        let h = FrameHeader {
            frame_type: FrameType::Request,
            flags: 0,
            stream_id: stream,
            body_len: u32::try_from(body.len()).unwrap(),
        };
        let mut out = h.to_bytes().to_vec();
        out.extend_from_slice(body);
        self.send.send_data(Bytes::from(out), false).unwrap();
    }

    /// Sends `req` on `stream` and returns the console's RESPONSE, which must come on the same stream with END_STREAM.
    async fn call(&mut self, stream: u64, req: &ChannelRequest) -> ChannelResponse {
        self.request_raw(stream, &req.encode().unwrap());
        let (h, body) = tokio::time::timeout(Duration::from_secs(5), self.next_non_ping())
            .await
            .expect("a RESPONSE in 5 s")
            .expect("RESPONSE");
        assert_eq!(h.frame_type, FrameType::Response, "{h:?}");
        assert_eq!(h.stream_id, stream);
        assert_eq!(h.flags & FLAG_END_STREAM, FLAG_END_STREAM);
        let r = ChannelResponse::decode(&body).unwrap();
        assert_eq!(r.request_id, req.request_id);
        r
    }

    /// The console's `SESSION_ERROR`, then the end of its body. A PING the console sent before it is skipped, never
    /// answered: the console may already have closed the stream, and a PONG on it is h2's `InactiveStreamId`.
    async fn session_error_then_close(&mut self) -> SessionError {
        let (h, body) = loop {
            let (h, body) = self.next().await.expect("SESSION_ERROR");
            if h.frame_type != FrameType::Ping {
                break (h, body);
            }
        };
        assert_eq!(h.frame_type, FrameType::SessionError, "{h:?}");
        assert!(
            self.next().await.is_none(),
            "the console closes after SESSION_ERROR"
        );
        SessionError::decode(&body).unwrap()
    }
}

/// A refusal RESPONSE: `status`, the `error` carrying `code`, and no body.
fn assert_refused(r: &ChannelResponse, status: u16, code: ErrorCode) {
    assert_eq!(
        (r.http_status, r.error.as_ref().map(|e| e.code)),
        (status, Some(code.get())),
        "{r:?}"
    );
    assert!(r.body.bytes().is_empty(), "a refusal carries no body");
}

/// A 200 RESPONSE's renew body.
fn renewed(r: &ChannelResponse) -> RenewResponse {
    assert_eq!((r.http_status, r.error.as_ref()), (200, None), "{r:?}");
    RenewResponse::decode(r.body.bytes()).unwrap()
}

fn der_chain(r: &RenewResponse) -> Vec<CertificateDer<'static>> {
    r.credential_chain
        .iter()
        .map(|d| CertificateDer::from(d.clone()))
        .collect()
}

/// ALLOW, the paired DENYs on the same device (keys/authn: each refusal persists nothing), the RN-5 retry, the RN-6
/// overlap admitting the old credential until the first new-generation session, and the old credential refused after
/// it.
#[test]
fn channel_renew_allow_retry_overlap_and_paired_denies() {
    rt().block_on(async {
        let b = bed("chan-renew").await;
        // long enough that the session idles through the HTTP views and credential checks between its frames (60 ms
        // closed it after 180 ms of silence under the train's load: InactiveStreamId on the next REQUEST)
        b.console.channels.set_heartbeat_ms(2_000);
        let g = 2;
        let card = Card::new(&b.console, 0x81, g);
        let old = h2_client(&b.server_cert, card.certified(card.chain.clone()));
        let (st, s, _) = open_cg(&old, b.addr, &card.node, g, 1).await.unwrap();
        assert_eq!(st, 200);
        let mut s = s.unwrap();
        let ack = handshake(&mut s, &hello_cg(&card, b.console_id, g, BINDING, 1)).await;
        let before = b.console.device_for_test(&card.node);
        assert_eq!(before.credential_generation, 1);
        let mut stream = 0;
        let mut seq = 0;
        let mut next = || {
            stream += 2;
            seq += 1;
            (stream, seq)
        };

        // DENY: another card-originated name (403 CON_ACTION_NOT_DELEGATED)
        let (sid, n) = next();
        let mut req = renew_envelope(&card, n, &renew_body(&card, &ack, g, 1));
        req.op = ChannelOp::Named("con.key.rotate".to_owned());
        assert_refused(&s.call(sid, &req).await, 403, con::CON_ACTION_NOT_DELEGATED);
        // DENY: target another node (403 ID_ROLE_MISMATCH)
        let (sid, n) = next();
        let mut req = renew_envelope(&card, n, &renew_body(&card, &ack, g, 1));
        req.target = NodeId::from_bytes([0x99; 16]).unwrap();
        assert_refused(&s.call(sid, &req).await, 403, id::ID_ROLE_MISMATCH);
        // DENY: a stale envelope binding generation (409 CON_BINDING_STALE)
        let (sid, n) = next();
        let mut req = renew_envelope(&card, n, &renew_body(&card, &ack, g, 1));
        req.binding_generation = NonZeroU64::new(g - 1).unwrap();
        assert_refused(&s.call(sid, &req).await, 409, con::CON_BINDING_STALE);
        // DENY: a nonce that is not this session's (the pop_sig over it is valid): 401 ID_KEY_POSSESSION_FAILED
        let (sid, n) = next();
        let mut body = renew_body(&card, &ack, g, 1);
        body.renew_nonce = [0x07; 32];
        body.pop_sig = pop(
            card.keys.as_ref(),
            &card.node,
            ack.session_id.as_bytes(),
            &body.renew_nonce,
            1,
        );
        assert_refused(
            &s.call(sid, &renew_envelope(&card, n, &body)).await,
            401,
            id::ID_KEY_POSSESSION_FAILED,
        );
        // DENY: pop_sig by another key (401)
        let (sid, n) = next();
        let other: Arc<dyn ServiceKeyStore + Send + Sync> =
            Arc::new(FileKeyStore::create(scratch("chan-renew-other").join("keys")).unwrap());
        other.generate(MK_KEY_NAME).unwrap();
        let mut body = renew_body(&card, &ack, g, 1);
        body.pop_sig = pop(
            other.as_ref(),
            &card.node,
            ack.session_id.as_bytes(),
            &ack.renew_nonce,
            1,
        );
        assert_refused(
            &s.call(sid, &renew_envelope(&card, n, &body)).await,
            401,
            id::ID_KEY_POSSESSION_FAILED,
        );
        // DENY: pop_sig over another credential generation (401)
        let (sid, n) = next();
        let mut body = renew_body(&card, &ack, g, 1);
        body.pop_sig = pop(
            card.keys.as_ref(),
            &card.node,
            ack.session_id.as_bytes(),
            &ack.renew_nonce,
            5,
        );
        assert_refused(
            &s.call(sid, &renew_envelope(&card, n, &body)).await,
            401,
            id::ID_KEY_POSSESSION_FAILED,
        );
        // nothing was persisted by any refusal
        assert_eq!(b.console.device_for_test(&card.node), before);

        // ALLOW: renew -> 200, generation 2, a leaf under this console's CA over the same MK and SAN, not_after ahead
        let (sid, n) = next();
        let good = renew_envelope(&card, n, &renew_body(&card, &ack, g, 1));
        let r = renewed(&s.call(sid, &good).await);
        assert_eq!(r.credential_generation.get(), 2);
        let (ca, identity) = b.console.issuer_for_test();
        let now_s = b.console.wall_s_for_test();
        let new_chain = der_chain(&r);
        let facts = check_mgmt_credential(
            &[new_chain[0].clone(), ca],
            &card.spki,
            &identity,
            &card.node,
            g,
            now_s,
        )
        .expect("the renewed leaf verifies under the console CA, with the same MK and SAN");
        assert_eq!(facts.not_after, r.credential_not_after);
        assert!(r.credential_not_after > now_s);
        assert_ne!(new_chain[0], card.chain[0], "a new leaf was issued");
        let after = b.console.device_for_test(&card.node);
        assert_eq!(
            (
                after.credential_generation,
                after.previous_credential_generation,
                after.last_renew_operation_key.clone()
            ),
            (2, Some(1), good.operation_key.clone())
        );
        // RN-9: the previous leaf is pinned by its SHA-256; RN-5/RN-6 (amended): its window ends at the previous leaf's
        // own notAfter, not after a fixed overlap (it is later than C2b's 1 h)
        let old_leaf_sha: String =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &card.chain[0])
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
        assert_eq!(
            after.previous_leaf_sha256_hex.as_deref(),
            Some(old_leaf_sha.as_str())
        );
        assert_eq!(
            after.overlap_until_unix_ms,
            Some(before.credential_not_after_unix_s * 1000)
        );
        assert!(after.overlap_until_unix_ms.unwrap() > b.console.wall_ms_for_test() + 3_600_000);
        // RN-8: both views show credential_generation 2
        let (item, entry) = views(&b.http, b.addr, &b.token, &card.node).await;
        assert_eq!(
            (
                &item["credential_generation"],
                &entry["credential_generation"]
            ),
            (&serde_json::json!(2), &serde_json::json!(2))
        );

        // DENY: the nonce of the successful renewal again (401), nothing persisted
        let (sid, n) = next();
        let again = renew_envelope(&card, n, &renew_body(&card, &ack, g, 1));
        assert_refused(
            &s.call(sid, &again).await,
            401,
            id::ID_KEY_POSSESSION_FAILED,
        );
        assert_eq!(b.console.device_for_test(&card.node), after);

        // RN-9 DENY: the old leaf naming generation 2 (the current one) in its header: 409, nothing recorded
        let (st, _, body) = open_cg(&old, b.addr, &card.node, g, 2).await.unwrap();
        assert_eq!(
            (st, detail_code(&body).as_str()),
            (409, "CON_BINDING_STALE")
        );
        // RN-9 DENY: the new leaf naming generation 1 (the previous one): 409, nothing recorded
        let new = h2_client(&b.server_cert, card.certified(new_chain.clone()));
        let (st, _, body) = open_cg(&new, b.addr, &card.node, g, 1).await.unwrap();
        assert_eq!(
            (st, detail_code(&body).as_str()),
            (409, "CON_BINDING_STALE")
        );
        assert_eq!(b.console.device_for_test(&card.node), after);

        // RN-9 ALLOW (paired, same device): the old leaf at header 1 is still admitted, and its HELLO accepted
        let (st, s2, body) = open_cg(&old, b.addr, &card.node, g, 1).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let mut s2 = s2.unwrap();
        let ack2 = handshake(&mut s2, &hello_cg(&card, b.console_id, g, BINDING, 1)).await;
        // Retry (RN-5): the same operation_key at record - 1 gets the byte-identical chain; nothing new is issued
        let retry = renew_envelope(&card, 1, &renew_body(&card, &ack2, g, 1));
        assert_eq!(retry.operation_key, good.operation_key);
        let r2 = renewed(&s2.call(2, &retry).await);
        assert_eq!(r2, r, "the retry replays the stored renewal");
        assert_eq!(b.console.device_for_test(&card.node), after);

        // RN-9 ALLOW: a session with the new leaf and header 2 is admitted; it ends the previous generation's window
        let (st, s3, body) = open_cg(&new, b.addr, &card.node, g, 2).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let mut s3 = s3.unwrap();
        handshake(&mut s3, &hello_cg(&card, b.console_id, g, BINDING, 2)).await;
        let cleared = b.console.device_for_test(&card.node);
        assert_eq!(
            (
                cleared.previous_credential_generation,
                cleared.previous_leaf_sha256_hex.clone(),
                cleared.overlap_until_unix_ms
            ),
            (None, None, None)
        );
        // RN-9 DENY: after the first new-generation session the old leaf gets 409 under either header
        for header in [1, 2] {
            let (st, _, body) = open_cg(&old, b.addr, &card.node, g, header).await.unwrap();
            assert_eq!(
                (st, detail_code(&body).as_str()),
                (409, "CON_BINDING_STALE"),
                "old leaf, header {header}"
            );
        }
        assert_eq!(b.console.device_for_test(&card.node), cleared);
        // ... and the new one is still admitted (paired)
        s3.send(FrameType::Ping, b"still-up");
        let (fh, _) = s3.next_non_ping().await.expect("PONG");
        assert_eq!(fh.frame_type, FrameType::Pong);
    });
}

/// RN-5/RN-6 (amended): once the previous leaf's notAfter has passed (the test hook moves the stored one), the old leaf
/// gets 409 and the RN-5 retry on a session opened before gets 409, while the new leaf is admitted; and the protocol
/// violations: a REQUEST before HELLO_ACK, on an odd stream ID or on a reused one is SESSION_ERROR, then close (paired
/// with a REQUEST on a new even stream that gets its RESPONSE).
#[test]
fn channel_renew_previous_window_ends_at_old_not_after_and_protocol_violations_close() {
    rt().block_on(async {
        let b = bed("chan-renew-expiry").await;
        // the card answers no PING while it builds and signs a renewal, or while the test moves the stored notAfter:
        // only the renewal window and the protocol violations are under test, never R-C7's silence. At `HB_MS` the
        // console closed the silent card after 3 x 60 ms under fsync load (RST_STREAM CANCEL, then "RESPONSE" in
        // `call`: 47 of 64 runs, 12 November 2026). R-C7 keeps its own test at `HB_MS`
        b.console.channels.set_heartbeat_ms(VIEW_HB_MS);
        let g = 1;
        let card = Card::new(&b.console, 0x91, g);
        let old = h2_client(&b.server_cert, card.certified(card.chain.clone()));
        let (_, s, _) = open_cg(&old, b.addr, &card.node, g, 1).await.unwrap();
        let mut s = s.unwrap();
        let ack = handshake(&mut s, &hello_cg(&card, b.console_id, g, BINDING, 1)).await;
        let good = renew_envelope(&card, 1, &renew_body(&card, &ack, g, 1));
        let r = renewed(&s.call(2, &good).await);
        drop(s);
        // before the previous leaf's notAfter: the old leaf at header 1 is admitted (a session for the retry below)
        let (st, s2, body) = open_cg(&old, b.addr, &card.node, g, 1).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let mut s2 = s2.unwrap();
        let ack2 = handshake(&mut s2, &hello_cg(&card, b.console_id, g, BINDING, 1)).await;
        // the previous leaf's notAfter is reached
        b.console
            .set_previous_not_after_for_test(&card.node, b.console.wall_ms_for_test());
        let expired = b.console.device_for_test(&card.node);
        // DENY: the RN-5 retry (same operation_key, previous generation) past the window gets 409, nothing written
        let retry = renew_envelope(&card, 1, &renew_body(&card, &ack2, g, 1));
        assert_eq!(retry.operation_key, good.operation_key);
        assert_refused(&s2.call(2, &retry).await, 409, con::CON_BINDING_STALE);
        drop(s2);
        // DENY: past the previous leaf's notAfter the old leaf gets 409
        let (st, _, body) = open_cg(&old, b.addr, &card.node, g, 1).await.unwrap();
        assert_eq!(
            (st, detail_code(&body).as_str()),
            (409, "CON_BINDING_STALE")
        );
        assert_eq!(b.console.device_for_test(&card.node), expired);
        // ALLOW: the new credential at header 2
        let new = h2_client(&b.server_cert, card.certified(der_chain(&r)));
        let (st, s, _) = open_cg(&new, b.addr, &card.node, g, 2).await.unwrap();
        assert_eq!(st, 200);
        let mut s = s.unwrap();
        let ack = handshake(&mut s, &hello_cg(&card, b.console_id, g, BINDING, 2)).await;

        // a REQUEST on a new even stream gets its RESPONSE (here a refusal: another name)
        let mut req = renew_envelope(&card, 1, &renew_body(&card, &ack, g, 2));
        req.op = ChannelOp::Named("con.key.rotate".to_owned());
        assert_refused(&s.call(2, &req).await, 403, con::CON_ACTION_NOT_DELEGATED);
        // DENY: the same stream ID again is a violation
        req.seq = NonZeroU64::new(2).unwrap();
        s.request_raw(2, &req.encode().unwrap());
        let e = s.session_error_then_close().await;
        assert_eq!(e.status.code, code_of(err::ERR_MALFORMED_MESSAGE));

        // DENY: an odd stream ID
        let (_, s, _) = open_cg(&new, b.addr, &card.node, g, 2).await.unwrap();
        let mut s = s.unwrap();
        let ack = handshake(&mut s, &hello_cg(&card, b.console_id, g, BINDING, 2)).await;
        let req = renew_envelope(&card, 1, &renew_body(&card, &ack, g, 2));
        s.request_raw(3, &req.encode().unwrap());
        let e = s.session_error_then_close().await;
        assert_eq!(e.status.code, code_of(err::ERR_MALFORMED_MESSAGE));

        // DENY: a REQUEST before HELLO_ACK
        let (_, s, _) = open_cg(&new, b.addr, &card.node, g, 2).await.unwrap();
        let mut s = s.unwrap();
        s.request_raw(2, &req.encode().unwrap());
        let e = s.session_error_then_close().await;
        assert_eq!(e.status.code, code_of(err::ERR_MALFORMED_MESSAGE));
        // and nothing of it was persisted: the record is the renewal's
        assert_eq!(
            b.console.device_for_test(&card.node).credential_generation,
            2
        );
    });
}

/// WP-D1-01 T5c (SEAM-23 §3.6.2, §3.7.3): an administrator's credential revoke and device removal, end to end.
///
/// - DENY (each leaves the device registered and its session up): no credential or a node's token is 401; a session
///   under `must_change` is 403 `AUZ_DENIED`; an unknown device is the concealed 404; a revoke without `{reason}` or a
///   DELETE with a body is `ERR_MALFORMED_MESSAGE`.
/// - ALLOW: revoke answers `revoked`; the live session gets `SESSION_ERROR(CON_CREDENTIAL_REVOKED)` and closes; a new
///   channel is 409 `CON_CREDENTIAL_REVOKED`; a repeat writes nothing. Remove answers `removed` with the same session
///   and channel effects; revoking a removed device leaves it removed. One `con.binding.revoked` and one
///   `con.binding.removed` audit record, naming the node and the administrator.
#[test]
#[allow(clippy::too_many_lines)]
fn channel_an_admin_revoke_or_remove_ends_the_session_and_refuses_the_channel() {
    rt().block_on(async {
        let b = bed("chan-revoke").await;
        // the console pings every 2 s; between the test's own reads each card's PINGs are answered by its own task
        // (`respond_to_pings`), so the R-C7 silence rule never depends on how long the test's other work takes
        b.console.channels.set_heartbeat_ms(2_000);
        let a = Card::new(&b.console, 0x61, 1);
        let r = Card::new(&b.console, 0x62, 1);
        let q = Card::new(&b.console, 0x64, 1);
        let ca = h2_client(&b.server_cert, a.certified(a.chain.clone()));
        let cr = h2_client(&b.server_cert, r.certified(r.chain.clone()));
        let cq = h2_client(&b.server_cert, q.certified(q.chain.clone()));
        let (_, sa, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut sa = sa.unwrap();
        handshake(&mut sa, &hello(&a, b.console_id, 1, BINDING)).await;
        let la = sa.respond_to_pings();
        let (_, sr, _) = open(&cr, b.addr, &r.node, 1).await.unwrap();
        let mut sr = sr.unwrap();
        handshake(&mut sr, &hello(&r, b.console_id, 1, BINDING)).await;
        let lr = sr.respond_to_pings();
        let http = |req: String| ask(&b.http, b.addr, req);
        let call = |method: &str, path: &str, token: Option<&str>, body: &str| {
            let auth = token.map_or_else(String::new, |t| format!("authorization: Bearer {t}\r\n"));
            format!(
                "{method} {path} HTTP/1.1\r\nhost: localhost\r\n{auth}content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let devices = "/v1/system/registered-devices";
        let revoke_a = format!("{devices}/{}/credentials/revoke", a.node.to_text());
        let remove_r = format!("{devices}/{}", r.node.to_text());
        let reason = r#"{"reason":"card retired"}"#;
        let token = b.token.as_str();
        let node = super::node_token();
        let (_, me) = http(format!("GET /v1/me HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\r\n"))
            .await
            .unwrap();
        let admin_id = nv_stx_types::id::PrincipalId::parse_text(
            serde_json::from_str::<serde_json::Value>(&me).unwrap()["principal_id"].as_str().unwrap(),
        )
        .unwrap();

        // DENY: no credential or a node's token, on both routes
        for t in [None, Some(node.as_str())] {
            let (st, body) = http(call("POST", &revoke_a, t, reason)).await.unwrap();
            assert_eq!((st, detail_code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
            let (st, body) = http(call("DELETE", &remove_r, t, "")).await.unwrap();
            assert_eq!((st, detail_code(&body).as_str()), (401, "AUZ_TOKEN_INVALID"), "{body}");
        }
        // DENY: a session under must_change
        b.console.store().set_must_change(admin_id, true).unwrap();
        let (st, body) = http(call("POST", &revoke_a, Some(token), reason)).await.unwrap();
        assert_eq!((st, detail_code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        let (st, body) = http(call("DELETE", &remove_r, Some(token), "")).await.unwrap();
        assert_eq!((st, detail_code(&body).as_str()), (403, "AUZ_DENIED"), "{body}");
        b.console.store().set_must_change(admin_id, false).unwrap();
        // DENY: malformed bodies and an unknown device
        let (_, body) = http(call("POST", &revoke_a, Some(token), "{}")).await.unwrap();
        assert_eq!(detail_code(&body), "ERR_MALFORMED_MESSAGE", "{body}");
        let (_, body) = http(call("DELETE", &remove_r, Some(token), reason)).await.unwrap();
        assert_eq!(detail_code(&body), "ERR_MALFORMED_MESSAGE", "{body}");
        let unknown = NodeId::from_bytes([0x63; 16]).unwrap().to_text();
        let (st, _) = http(call("POST", &format!("{devices}/{unknown}/credentials/revoke"), Some(token), reason))
            .await
            .unwrap();
        assert_eq!(st, 404);
        let (st, _) = http(call("DELETE", &format!("{devices}/{unknown}"), Some(token), "")).await.unwrap();
        assert_eq!(st, 404);
        // ... and both devices are still registered with their sessions up (the other card's task answering meanwhile)
        let mut la = Some(la);
        let mut lr = Some(lr);
        for (card, l) in [(&a, &mut la), (&r, &mut lr)] {
            let (item, _) = views(&b.http, b.addr, token, &card.node).await;
            assert_eq!(item["state"], "registered", "{item}");
            let mut s = l.take().unwrap().stop().await;
            s.send(FrameType::Ping, b"still-up");
            let (fh, _) = s.next_non_ping().await.expect("PONG");
            assert_eq!(fh.frame_type, FrameType::Pong);
            *l = Some(s.respond_to_pings());
        }
        let (la, lr) = (la.unwrap(), lr.unwrap());

        // DENY (review HIGH-1): a stream admitted before the revoke whose HELLO comes after it never becomes a session
        let (st, sq, _) = open(&cq, b.addr, &q.node, 1).await.unwrap();
        assert_eq!(st, 200);
        let mut sq = sq.unwrap();
        let revoke_q = format!("{devices}/{}/credentials/revoke", q.node.to_text());
        let (st, body) = http(call("POST", &revoke_q, Some(token), reason)).await.unwrap();
        assert_eq!(st, 200, "{body}");
        sq.send(FrameType::Hello, &hello(&q, b.console_id, 1, BINDING).encode().unwrap());
        let e = tokio::time::timeout(Duration::from_secs(3), sq.session_error_then_close()).await.unwrap();
        assert_eq!(e.status.code, code_of(con::CON_CREDENTIAL_REVOKED));
        let (item, _) = views(&b.http, b.addr, token, &q.node).await;
        assert_eq!(item["channel"]["state"], "disconnected", "{item}");

        // ALLOW: revoke A; its session is ended with CON_CREDENTIAL_REVOKED and its channel refused from then on
        let (st, body) = http(call("POST", &revoke_a, Some(token), reason)).await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"], "revoked");
        let mut sa = la.stop().await;
        let e = tokio::time::timeout(Duration::from_secs(3), sa.session_error_then_close()).await.unwrap();
        assert_eq!(e.status.code, code_of(con::CON_CREDENTIAL_REVOKED));
        let (st, _, body) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        assert_eq!((st, detail_code(&body).as_str()), (409, "CON_CREDENTIAL_REVOKED"));
        let (st, body) = http(call("POST", &revoke_a, Some(token), reason)).await.unwrap();
        assert_eq!(st, 200, "a repeat revoke: {body}");

        // ALLOW: remove R; the same session and channel effects; a revoke afterwards leaves it removed
        let (st, body) = http(call("DELETE", &remove_r, Some(token), "")).await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"], "removed");
        let mut sr = lr.stop().await;
        let e = tokio::time::timeout(Duration::from_secs(3), sr.session_error_then_close()).await.unwrap();
        assert_eq!(e.status.code, code_of(con::CON_CREDENTIAL_REVOKED));
        let (st, _, body) = open(&cr, b.addr, &r.node, 1).await.unwrap();
        assert_eq!((st, detail_code(&body).as_str()), (409, "CON_CREDENTIAL_REVOKED"));
        let (st, body) = http(call("POST", &format!("{remove_r}/credentials/revoke"), Some(token), reason)).await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"], "removed");
        let (st, _) = http(call("DELETE", &remove_r, Some(token), "")).await.unwrap();
        assert_eq!(st, 200, "a repeat remove");

        // the audit: exactly one record per change, naming the node and the administrator
        let audit = b.console.store().read(crate::store::tests::c1_view).unwrap();
        let of = |kind: &str| audit.iter().filter(|x| x.kind == kind).cloned().collect::<Vec<_>>();
        let (revoked, removed) = (of("con.binding.revoked"), of("con.binding.admin_removed"));
        assert_eq!(revoked.len(), 2, "A and Q: {audit:?}");
        assert_eq!(removed.len(), 1, "{audit:?}");
        assert_eq!(revoked[0].node.as_deref(), Some(q.node.to_text().as_str()));
        assert_eq!(revoked[1].node.as_deref(), Some(a.node.to_text().as_str()));
        assert_eq!(removed[0].node.as_deref(), Some(r.node.to_text().as_str()));
        assert!(revoked.iter().all(|x| x.action == 13) && removed[0].action == 14);
        for x in revoked.iter().chain(&removed) {
            assert_eq!(x.resource_kind, "registered_device");
            assert_eq!(x.principal.as_deref(), Some(admin_id.to_text().as_str()));
        }
    });
}

/// CT-CON-16 (SEAM-23 INV-CON-16, §3.6.2, §3.6.3), the console half: a credential an administrator revoked never
/// reconnects; only a fresh credential generation from a re-authorization does.
///
/// - DENY: after `POST …/credentials/revoke` the card's live session gets `SESSION_ERROR(CON_CREDENTIAL_REVOKED)`, a
///   reconnect with the same credential is 409 `CON_CREDENTIAL_REVOKED` and the record's revoked floor is 1; after the
///   re-authorization the revoked credential (generation 1) is still refused, 409 `CON_BINDING_STALE` (RN-9: its leaf
///   is no longer the stored one), and a HELLO naming generation 1 on the new leaf never gets past the open either.
/// - ALLOW: the same card re-authorizes under the same `MK` (`prior_binding` naming this console and the binding
///   generation; the real create, approve and redeem routes), the redeem issues credential generation 2, a channel
///   under it is `200`, its HELLO at generation 2 gets a `HELLO_ACK` from this console, the session answers a PING and
///   the views show it `connected` at generation 2.
///
/// The card half (a request under a revoked credential generation refused `CON_CREDENTIAL_REVOKED`, the re-authorized
/// generation served) is `nv-stx-agent`'s `ct_con_16_…` in `mgmt/console/tests/delegation.rs`.
#[test]
#[allow(clippy::too_many_lines)]
fn ct_con_16_a_revoked_credential_never_reconnects_and_a_reauthorized_generation_does() {
    use super::enroll::{get, post, val};
    use crate::api::enroll::{CREATE_SCHEMA, POP_ALG, b64, hex, unb64};
    use nv_stx_identity::cert::{enroll_request_digest, enrollment_csr, redeem_digest};
    use nv_stx_identity::node::NodeFingerprint;
    const AUTHS: &str = "/v1/system/device-authorizations";
    rt().block_on(async {
        let b = bed("chan-ct-con-16").await;
        b.console.channels.set_heartbeat_ms(VIEW_HB_MS);
        let g = 2;
        let card = Card::new(&b.console, 0x66, g);
        let token = b.token.as_str();
        let http = |req: String| ask(&b.http, b.addr, req);
        let node = card.node.to_text();
        let old = h2_client(&b.server_cert, card.certified(card.chain.clone()));
        let (st, s, _) = open(&old, b.addr, &card.node, g).await.unwrap();
        assert_eq!(st, 200);
        let mut s = s.unwrap();
        handshake(&mut s, &hello(&card, b.console_id, g, BINDING)).await;

        // DENY: the administrator's revoke ends the live session; the same credential is refused from then on
        let (st, body) = http(post(
            &format!("/v1/system/registered-devices/{node}/credentials/revoke"),
            Some(token),
            &serde_json::json!({"reason": "ct-con-16"}),
        ))
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let e = tokio::time::timeout(Duration::from_secs(3), s.session_error_then_close())
            .await
            .unwrap();
        assert_eq!(e.status.code, code_of(con::CON_CREDENTIAL_REVOKED));
        let (st, _, body) = open(&old, b.addr, &card.node, g).await.unwrap();
        assert_eq!(
            (st, detail_code(&body).as_str()),
            (409, "CON_CREDENTIAL_REVOKED")
        );
        let revoked = b.console.device_for_test(&card.node);
        assert_eq!(
            (
                revoked.state.as_str(),
                revoked.credential_generation,
                revoked.revoked_credential_floor
            ),
            ("revoked", 1, 1)
        );

        // ALLOW: a re-authorization of the same binding under the same MK (the create reserves nothing: floor g - 1)
        let nonce = [0x16u8; 32];
        let floor = g - 1;
        let csr = enrollment_csr(
            &*card.keys,
            &card.node,
            &enroll_request_digest(&nonce, floor),
        )
        .unwrap();
        let identity = b.console.issuer_for_test().1;
        let fingerprint = NodeFingerprint::compute(card.node.as_bytes(), &card.spki)
            .unwrap()
            .display();
        let create = serde_json::json!({
            "schema": CREATE_SCHEMA,
            "request_id": "rq-ct-con-16",
            "node_id": node,
            "key_epoch": 1,
            "csr_der_b64": b64(&csr, false),
            "request_nonce_b64": b64(&nonce, false),
            "binding_floor": floor,
            "fingerprint": fingerprint,
            "expected_console_identity": identity,
            "requested_actions": ["dev", "observe"],
            "device_hint": {"psid": "MT_0000000884", "model": "B3220"},
            "agent": {"version": "0.1.0", "loaded_core_digest": format!("sha256:{}", "0".repeat(64)),
                      "mode": "Development", "development_epoch": 2},
            "prior_binding": {"console_id": b.console_id.to_text(), "console_identity": identity,
                              "binding_generation": g},
        });
        let (st, body) = http(post(AUTHS, None, &create)).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let v = val(&body);
        assert_eq!(v["binding_generation"], g);
        let (dz, dc) = (
            v["device_authorization_id"].as_str().unwrap().to_owned(),
            v["device_code"].as_str().unwrap().to_owned(),
        );
        let (st, body) = http(get(&format!("{AUTHS}/{dz}"), Some(token))).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let nonce_sha256 =
            hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &nonce).as_ref());
        let approval = serde_json::json!({"expected_fingerprint": fingerprint,
            "expected_request_nonce_sha256": nonce_sha256, "delegated_actions": ["observe"], "reason": "ct-con-16"});
        let (st, body) = http(post(&format!("{AUTHS}/{dz}/approve"), Some(token), &approval))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        let dz_bytes = nv_stx_types::id::DeviceAuthorizationId::parse_text(&dz).unwrap();
        let sig = card
            .keys
            .sign(MK_KEY_NAME, &redeem_digest(dz_bytes.as_bytes(), &nonce, 1))
            .unwrap();
        let redeem = serde_json::json!({"device_code": dc, "poll_seq": 1,
            "pop": {"alg": POP_ALG, "sig_b64": b64(&sig, false)}});
        let (st, body) = http(post(&format!("{AUTHS}/{dz}/redeem"), None, &redeem))
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        let r = val(&body);
        assert_eq!(r["credential_generation"], 2, "{body}");
        let new_chain: Vec<CertificateDer<'static>> = r["credential_chain_der_b64"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| CertificateDer::from(unb64(c.as_str().unwrap(), false).unwrap()))
            .collect();
        let reauthorized = b.console.device_for_test(&card.node);
        assert_eq!(
            (
                reauthorized.state.as_str(),
                reauthorized.binding_generation,
                reauthorized.credential_generation,
                reauthorized.revoked_credential_floor
            ),
            ("registered", g, 2, 1)
        );

        // DENY (after the re-authorization): the revoked generation-1 credential still never reconnects, and the new
        // leaf naming generation 1 is refused too; nothing of either is recorded
        let (st, _, body) = open(&old, b.addr, &card.node, g).await.unwrap();
        assert_eq!((st, detail_code(&body).as_str()), (409, "CON_BINDING_STALE"));
        let new = h2_client(&b.server_cert, card.certified(new_chain));
        let (st, _, body) = open_cg(&new, b.addr, &card.node, g, 1).await.unwrap();
        assert_eq!((st, detail_code(&body).as_str()), (409, "CON_BINDING_STALE"));
        assert_eq!(b.console.device_for_test(&card.node), reauthorized);

        // ALLOW: the fresh generation connects; its HELLO is accepted and the session is live
        let (st, s, body) = open_cg(&new, b.addr, &card.node, g, 2).await.unwrap();
        assert_eq!(st, 200, "{body}");
        let mut s = s.unwrap();
        let ack = handshake(&mut s, &hello_cg(&card, b.console_id, g, BINDING, 2)).await;
        assert_eq!(
            (ack.console_id, ack.binding_generation.get()),
            (b.console_id, g)
        );
        s.send(FrameType::Ping, b"ctcon-16");
        let (fh, _) = s.next_non_ping().await.expect("PONG");
        assert_eq!(fh.frame_type, FrameType::Pong);
        await_state(&b.http, b.addr, token, &card.node, "connected").await;
        let (item, entry) = views(&b.http, b.addr, token, &card.node).await;
        assert_eq!(
            (
                &item["credential_generation"],
                &entry["credential_generation"]
            ),
            (&serde_json::json!(2), &serde_json::json!(2))
        );
    });
}

/// WP-D1-01 T5b: the console's own REQUEST on its odd stream, and its RESPONSE on the same stream.
impl Session {
    /// The console's next frame that is not a PING: it must be a `con.delegation.update` REQUEST on an odd stream.
    async fn update_request(&mut self) -> (u64, ChannelRequest, DelegationUpdate) {
        let (h, body) = tokio::time::timeout(Duration::from_secs(5), self.next_non_ping())
            .await
            .expect("a REQUEST in 5 s")
            .expect("REQUEST");
        assert_eq!(h.frame_type, FrameType::Request, "{h:?}");
        assert_eq!(h.stream_id % 2, 1, "console streams are odd");
        let req = ChannelRequest::decode(&body).unwrap();
        assert_eq!(req.op, ChannelOp::Named(DELEGATION_UPDATE_OP.to_owned()));
        assert_eq!(req.action_group, ActionGroup::Observe);
        let BodyDescriptor::Inline(b) = &req.body else {
            panic!("inline body")
        };
        let u = DelegationUpdate::decode(b).unwrap();
        (h.stream_id, req, u)
    }

    /// The card's RESPONSE `r` on `stream`.
    fn respond(&mut self, stream: u64, r: &ChannelResponse) {
        let body = r.encode().unwrap();
        let h = FrameHeader {
            frame_type: FrameType::Response,
            flags: FLAG_END_STREAM,
            stream_id: stream,
            body_len: u32::try_from(body.len()).unwrap(),
        };
        let mut out = h.to_bytes().to_vec();
        out.extend_from_slice(&body);
        self.send.send_data(Bytes::from(out), false).unwrap();
    }

    /// The card's 200 to `req`: `effective` at `revision`.
    fn answer(
        &mut self,
        stream: u64,
        req: &ChannelRequest,
        effective: &[ActionGroup],
        revision: u64,
    ) {
        let a = DelegationAnswer {
            effective: effective.to_vec(),
            delegation_revision: NonZeroU64::new(revision).unwrap(),
            critical_keys: Vec::new(),
        };
        self.respond(
            stream,
            &ChannelResponse {
                request_id: req.request_id,
                http_status: 200,
                error: None,
                headers: Vec::new(),
                operation_id: None,
                body: BodyDescriptor::Inline(a.encode().unwrap()),
                critical_keys: Vec::new(),
            },
        );
    }

    /// The card's refusal of `req` with `code` at `status`.
    fn refuse(&mut self, stream: u64, req: &ChannelRequest, status: u16, code: ErrorCode) {
        self.respond(
            stream,
            &ChannelResponse {
                request_id: req.request_id,
                http_status: status,
                error: Some(ErrorStatus {
                    code: code.get(),
                    ..ErrorStatus::default()
                }),
                headers: Vec::new(),
                operation_id: None,
                body: BodyDescriptor::Empty,
                critical_keys: Vec::new(),
            },
        );
    }

    /// A PING the console answers: the session is up.
    async fn still_up(&mut self) {
        self.send(FrameType::Ping, b"still-up");
        let (fh, _) = tokio::time::timeout(Duration::from_secs(3), self.next_non_ping())
            .await
            .expect("PONG in 3 s")
            .expect("PONG");
        assert_eq!(fh.frame_type, FrameType::Pong);
    }
}

/// XO-raised HIGH (the #1579 server finding): the device PATCH holds approve's ceiling, `delegated_actions` ⊆ the card's
/// `requested_actions`, through the real handler.
/// - DENY, nothing written (revision, set and pending unchanged): a set past the card's request (`transfer` included,
///   and one other group) is `CON_ACTION_NOT_DELEGATED`, before any channel rule; an authorization that cannot be
///   found fails closed the same way.
/// - ALLOW: a narrowing within the ceiling is 202 pending; a widening that stays within it passes the ceiling and
///   meets only the channel rule (offline: `CON_CHANNEL_DISCONNECTED`, not the ceiling's code).
#[test]
fn a_device_patch_never_delegates_past_what_the_card_requested() {
    rt().block_on(async {
        let b = bed("chan-ceiling").await;
        let a = Card::new(&b.console, 0x72, 1);
        let node = a.node.to_text();
        let names = |x: &[&str]| x.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        // the card requested observe and dev at its enrollment, and holds observe and dev at revision 1
        let set_request = |requested: &[&str], dz: &str| {
            let (requested, dz) = (names(requested), dz.to_owned());
            b.console
                .store()
                .transact(|e| {
                    let mut d = e.device(&node).unwrap().clone();
                    d.delegated_actions = names(&["observe", "dev"]);
                    d.device_authorization_id = dz.clone();
                    let mut auth = e.authorization("dz_test").unwrap().clone();
                    auth.id = dz.clone();
                    auth.requested_actions = requested.clone();
                    Ok::<_, ()>((
                        vec![crate::store::Rec::Authorization(auth), crate::store::Rec::Device(d)],
                        (),
                    ))
                })
                .unwrap();
        };
        set_request(&["observe", "dev"], "dz_ceiling");
        let item = format!("/v1/system/registered-devices/{node}");
        let patch = |rev: u64, body: &str| {
            let req = format!(
                "PATCH {item} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {}\r\nif-match: \"r{rev}\"\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                b.token,
                body.len()
            );
            ask(&b.http, b.addr, req)
        };
        let state = || {
            let d = b.console.store().read(|e| e.device(&node).cloned()).unwrap().unwrap();
            (d.revision(), d.delegation_revision, d.delegated_actions.clone(), d.pending_delegation.clone())
        };
        let before = state();
        assert_eq!(before, (1, 1, names(&["observe", "dev"]), None));

        // DENY: past the request, transfer included; nothing written
        for wide in [
            r#"{"delegated_actions":["observe","dev","transfer"]}"#,
            r#"{"delegated_actions":["transfer"]}"#,
            r#"{"delegated_actions":["observe","packages"]}"#,
            r#"{"labels":{"rack":"r1"},"delegated_actions":["observe","dev","transfer"]}"#,
        ] {
            let (st, body) = patch(1, wide).await.unwrap();
            assert_eq!(detail_code(&body), "CON_ACTION_NOT_DELEGATED", "{wide}: {st} {body}");
            assert!(st >= 400, "{wide}: {st}");
            assert_eq!(state(), before, "{wide}: nothing written");
        }
        let d = b.console.store().read(|e| e.device(&node).cloned()).unwrap().unwrap();
        assert!(d.labels.is_empty(), "a refused PATCH writes none of its members");

        // ALLOW: a widening within the ceiling passes it and meets only the channel rule (the card is offline)
        set_request(&["observe", "dev", "packages"], "dz_ceiling2");
        let before = state();
        let (st, body) = patch(1, r#"{"delegated_actions":["observe","dev","packages"]}"#).await.unwrap();
        assert_eq!(detail_code(&body), "CON_CHANNEL_DISCONNECTED", "{st} {body}");
        assert_eq!(state(), before);

        // ALLOW: a narrowing within the ceiling is pending at revision 2
        let (st, body) = patch(1, r#"{"delegated_actions":["observe"]}"#).await.unwrap();
        assert_eq!(st, 202, "{body}");
        let (rev, drev, set, pending) = state();
        assert_eq!((rev, drev, set), (2, 1, names(&["observe", "dev"])));
        assert_eq!(pending.map(|p| p.approval), Some(names(&["observe"])));

        // DENY: an authorization that cannot be found fails closed
        b.console
            .store()
            .transact(|e| {
                let mut d = e.device(&node).unwrap().clone();
                d.device_authorization_id = "dz_missing".to_owned();
                d.pending_delegation = None;
                Ok::<_, ()>((vec![crate::store::Rec::Device(d)], ()))
            })
            .unwrap();
        let before = state();
        let (st, body) = patch(before.0, r#"{"delegated_actions":["observe"]}"#).await.unwrap();
        assert_eq!(detail_code(&body), "CON_ACTION_NOT_DELEGATED", "{st} {body}");
        assert_eq!(state(), before);
    });
}

/// WP-D1-01 T5b (SEAM-23 owner rulings R-C3-2..R-C3-4), the console half of `con.delegation.update`, against an
/// in-test card that checks each REQUEST the console sends and answers it:
///
/// - DENY, nothing written (revision, set and pending unchanged): a widening while the card is offline is 504
///   `CON_CHANNEL_DISCONNECTED`; an unknown group or an empty set is 400; a second change while one is pending is 503
///   `CON_CHANNEL_BUSY`; a HELLO at neither the stored nor the pending revision is `CON_BINDING_STALE`; a RESPONSE
///   with no outstanding REQUEST is `SESSION_ERROR(ERR_MALFORMED_MESSAGE)`.
/// - ALLOW: an offline narrowing is 202 pending at revision + 1 and narrows the console's own use at once; after the
///   card's HELLO the console sends it (stream 1, `seq` 1, key 6 the HELLO's revision) and stores the card's answer;
///   a live change answers 200 with the card's effective set at the next revision and the session stays up; a card's
///   refusal is relayed and clears the pending change; a lost answer leaves it pending (202), and the card's next
///   HELLO at the proposed revision is admitted and gets the replay (key 6 = proposed).
#[test]
#[allow(clippy::too_many_lines)]
fn channel_delegation_update_pending_replay_and_paired_denies() {
    rt().block_on(async {
        let b = bed("chan-deleg").await;
        b.console.channels.set_heartbeat_ms(2_000);
        let a = Card::new(&b.console, 0x71, 1);
        let node = a.node.to_text();
        // the card holds observe and dev at revision 1
        b.console
            .store()
            .transact(|e| {
                let mut d = e.device(&node).unwrap().clone();
                d.delegated_actions = vec!["observe".to_owned(), "dev".to_owned()];
                Ok::<_, ()>((vec![crate::store::Rec::Device(d)], ()))
            })
            .unwrap();
        let ca = h2_client(&b.server_cert, a.certified(a.chain.clone()));
        let item = format!("/v1/system/registered-devices/{node}");
        let token = b.token.clone();
        let (http, addr) = (b.http.clone(), b.addr);
        let patch = move |rev: u64, body: &str| {
            let (http, token, item) = (http.clone(), token.clone(), item.clone());
            let body = body.to_owned();
            async move {
                let req = format!(
                    "PATCH {item} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\nif-match: \"r{rev}\"\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                );
                let (st, body) = ask(&http, addr, req).await.unwrap();
                (st, body)
            }
        };
        let record = || {
            b.console
                .store()
                .read(|e| e.device(&node).cloned())
                .unwrap()
                .unwrap()
        };
        let state = |d: &crate::store::RegisteredDevice| {
            (
                d.revision(),
                d.delegation_revision,
                d.delegated_actions.clone(),
                d.pending_delegation.clone(),
            )
        };
        let names = |x: &[&str]| x.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let pend = |x: &[&str], p: u64| {
            Some(crate::store::PendingDelegation {
                approval: names(x),
                proposed: p,
            })
        };

        // DENY: a widening while the card is offline; an unknown group; an empty set
        let (st, body) = patch(1, r#"{"delegated_actions":["observe","dev","transfer"]}"#).await;
        assert_eq!((st, detail_code(&body).as_str()), (504, "CON_CHANNEL_DISCONNECTED"), "{body}");
        for bad in [r#"{"delegated_actions":["bogus"]}"#, r#"{"delegated_actions":[]}"#] {
            let (st, body) = patch(1, bad).await;
            assert_eq!((st, detail_code(&body).as_str()), (400, "ERR_MALFORMED_MESSAGE"), "{bad}: {body}");
        }
        assert_eq!(state(&record()), (1, 1, names(&["observe", "dev"]), None));

        // ALLOW: an offline narrowing is pending at revision 2 and narrows the console's own use at once
        let (st, body) = patch(1, r#"{"delegated_actions":["observe"]}"#).await;
        assert_eq!(st, 202, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["pending_delegation"], serde_json::json!({"approval": ["observe"], "proposed": 2}), "{body}");
        assert_eq!(state(&record()), (2, 1, names(&["observe", "dev"]), pend(&["observe"], 2)));
        assert!(record().delegates("observe") && !record().delegates("dev"));
        // DENY: a second change while one is pending
        let (st, body) = patch(2, r#"{"delegated_actions":["observe","dev"]}"#).await;
        assert_eq!((st, detail_code(&body).as_str()), (503, "CON_CHANNEL_BUSY"), "{body}");
        // DENY: a HELLO at neither the stored (1) nor the pending (2) revision
        let (_, s, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut s = s.unwrap();
        let mut h = hello(&a, b.console_id, 1, BINDING);
        h.delegation_revision = 3;
        s.send(FrameType::Hello, &h.encode().unwrap());
        let e = tokio::time::timeout(Duration::from_secs(3), s.session_error_then_close()).await.unwrap();
        assert_eq!(e.status.code, code_of(con::CON_BINDING_STALE));

        // ALLOW: the card's HELLO at 1; the console sends the pending change first and stores the card's answer
        let (_, s, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut s = s.unwrap();
        handshake(&mut s, &hello(&a, b.console_id, 1, BINDING)).await;
        let (stream, req, u) = s.update_request().await;
        assert_eq!((stream, req.seq.get(), req.delegation_revision, req.target), (1, 1, 1, a.node));
        assert_eq!((u.approval.clone(), u.proposed_revision.get()), (vec![ActionGroup::Observe], 2));
        assert!(req.operation_key.is_some());
        s.answer(stream, &req, &[ActionGroup::Observe], 2);
        s.still_up().await;
        assert_eq!(state(&record()), (2, 2, names(&["observe"]), None));

        // ALLOW: a live widening the card refuses is relayed and clears the pending change
        let p = tokio::spawn(patch(2, r#"{"delegated_actions":["observe","transfer"]}"#));
        let (stream, req, u) = s.update_request().await;
        assert_eq!((stream, req.seq.get(), req.delegation_revision, u.proposed_revision.get()), (3, 2, 2, 3));
        s.refuse(stream, &req, 403, con::CON_ACTION_NOT_DELEGATED);
        let (st, body) = p.await.unwrap();
        assert_eq!((st, detail_code(&body).as_str()), (403, "CON_ACTION_NOT_DELEGATED"), "{body}");
        assert_eq!(state(&record()), (3, 2, names(&["observe"]), None));

        // ALLOW: a live widening the card applies (its effective set, under its ceiling) answers 200 at revision 3
        let p = tokio::spawn(patch(3, r#"{"delegated_actions":["observe","dev","transfer"]}"#));
        let (stream, req, u) = s.update_request().await;
        assert_eq!((stream, req.delegation_revision, u.proposed_revision.get()), (5, 2, 3));
        s.answer(stream, &req, &[ActionGroup::Observe, ActionGroup::Dev], 3);
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!((v["delegation_revision"].clone(), v["delegated_actions"].clone()), (serde_json::json!(3), serde_json::json!(["observe", "dev"])), "{body}");
        assert!(v.get("pending_delegation").is_none(), "{body}");
        s.still_up().await;

        // ALLOW: a lost answer (the card closes without answering) leaves the change pending: 202
        let p = tokio::spawn(patch(4, r#"{"delegated_actions":["observe"]}"#));
        let (stream, req, u) = s.update_request().await;
        assert_eq!((stream, req.delegation_revision, u.proposed_revision.get()), (7, 3, 4));
        s.send(FrameType::GoAway, &GoAway { last_accepted_stream: 0, reason: 0, retry_after_ms: 0 }.encode().unwrap());
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 202, "{body}");
        assert_eq!(state(&record()), (5, 3, names(&["observe", "dev"]), pend(&["observe"], 4)));
        await_state(&b.http, b.addr, &b.token, &a.node, "disconnected").await;

        // ALLOW (R-C3-2): the card applied it; its HELLO at the proposed revision 4 is admitted and gets the replay
        let (_, s, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut s = s.unwrap();
        let mut h = hello(&a, b.console_id, 1, BINDING);
        h.delegation_revision = 4;
        handshake(&mut s, &h).await;
        let (stream, req, u) = s.update_request().await;
        assert_eq!((stream, req.seq.get(), req.delegation_revision, u.proposed_revision.get()), (1, 1, 4, 4));
        s.answer(stream, &req, &[ActionGroup::Observe], 4);
        s.still_up().await;
        assert_eq!(state(&record()), (5, 4, names(&["observe"]), None));

        // DENY: a RESPONSE with no outstanding REQUEST
        s.answer(9, &req, &[ActionGroup::Observe], 4);
        let e = tokio::time::timeout(Duration::from_secs(3), s.session_error_then_close()).await.unwrap();
        assert_eq!(e.status.code, code_of(err::ERR_MALFORMED_MESSAGE));
        assert_eq!(state(&record()), (5, 4, names(&["observe"]), None));

        // DENY: a HELLO at the stored revision + 1 with no pending change
        let (_, s, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut s = s.unwrap();
        let mut h = hello(&a, b.console_id, 1, BINDING);
        h.delegation_revision = 5;
        s.send(FrameType::Hello, &h.encode().unwrap());
        let e = tokio::time::timeout(Duration::from_secs(3), s.session_error_then_close()).await.unwrap();
        assert_eq!(e.status.code, code_of(con::CON_BINDING_STALE));

        // a lost answer again: {observe, dev} pending at 5
        let lose = |rev: u64| {
            let ca = ca.clone();
            let p = patch.clone();
            let (addr, node, console_id) = (b.addr, a.node, b.console_id);
            // the card at the stored revision 4
            let mut h = hello(&a, console_id, 1, BINDING);
            h.delegation_revision = 4;
            async move {
                let (_, s, _) = open(&ca, addr, &node, 1).await.unwrap();
                let mut s = s.unwrap();
                handshake(&mut s, &h).await;
                let pending = tokio::spawn(p(rev, r#"{"delegated_actions":["observe","dev"]}"#));
                let (_, _, u) = s.update_request().await;
                assert_eq!(u.proposed_revision.get(), 5);
                s.send(FrameType::GoAway, &GoAway { last_accepted_stream: 0, reason: 0, retry_after_ms: 0 }.encode().unwrap());
                let (st, body) = pending.await.unwrap();
                assert_eq!(st, 202, "{body}");
            }
        };
        lose(5).await;
        assert_eq!(state(&record()), (6, 4, names(&["observe"]), pend(&["observe", "dev"], 5)));
        await_state(&b.http, b.addr, &b.token, &a.node, "disconnected").await;

        // DENY (R-C3-2): the HELLO claims 5; before the replay's answer is stored a renewal against 5 is stale; the card
        // refuses the replay (it holds another set at 5), so 5 is never adopted: SESSION_ERROR(CON_BINDING_STALE)
        let (_, s, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut s = s.unwrap();
        let mut h = hello(&a, b.console_id, 1, BINDING);
        h.delegation_revision = 5;
        let ack = handshake(&mut s, &h).await;
        let (stream, req, _) = s.update_request().await;
        assert_eq!((req.delegation_revision, stream), (5, 1));
        let mut renew = renew_envelope(&a, 1, &renew_body(&a, &ack, 1, 1));
        renew.delegation_revision = 5;
        assert_refused(&s.call(2, &renew).await, 409, con::CON_BINDING_STALE);
        s.refuse(stream, &req, 409, con::CON_BINDING_STALE);
        let e = tokio::time::timeout(Duration::from_secs(3), s.session_error_then_close()).await.unwrap();
        assert_eq!(e.status.code, code_of(con::CON_BINDING_STALE));
        assert_eq!(state(&record()), (6, 4, names(&["observe"]), None));
        assert_eq!(record().credential_generation, 1, "nothing renewed");
        await_state(&b.http, b.addr, &b.token, &a.node, "disconnected").await;

        // ALLOW (R-C3-2): the lost-answer window; the HELLO claims 5, the replay's answer is stored, then the renewal
        // against 5 passes
        lose(6).await;
        assert_eq!(state(&record()), (7, 4, names(&["observe"]), pend(&["observe", "dev"], 5)));
        await_state(&b.http, b.addr, &b.token, &a.node, "disconnected").await;
        let (_, s, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut s = s.unwrap();
        let ack = handshake(&mut s, &h).await;
        let (stream, req, _) = s.update_request().await;
        s.answer(stream, &req, &[ActionGroup::Observe, ActionGroup::Dev], 5);
        s.still_up().await;
        assert_eq!(state(&record()), (7, 5, names(&["observe", "dev"]), None));
        let mut renew = renew_envelope(&a, 1, &renew_body(&a, &ack, 1, 1));
        renew.delegation_revision = 5;
        let r = s.call(2, &renew).await;
        assert_eq!(renewed(&r).credential_generation.get(), 2);
    });
}

/// One `PATCH` of `node`'s registry item at `If-Match: "r<rev>"` with `body` (owned inputs, so it can be spawned while
/// the in-test card answers the console).
async fn patch_actions(
    http: tokio_rustls::TlsConnector,
    addr: SocketAddr,
    token: String,
    node: String,
    rev: u64,
    body: &'static str,
) -> (u16, String) {
    let req = format!(
        "PATCH /v1/system/registered-devices/{node} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\nif-match: \"r{rev}\"\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    ask(&http, addr, req).await.unwrap()
}

/// #1244 review M2 (supersede race): the card applied the update sent on its older session A (now at revision 2) but
/// its answer never came, and its new session B's HELLO raced the apply (at 1). B sends the pending change at key 6 = 1
/// and the card refuses it `CON_BINDING_STALE`. That refusal does not prove the change was not applied, so:
///
/// - DENY (no wedge): the change stays pending and session B closes; nothing else is written;
/// - ALLOW: the card reconnects at revision 2 without re-enrolment, gets the replay, and the console stores {observe,
///   dev} at 2 with nothing pending.
#[test]
fn channel_a_stale_refusal_after_a_superseded_send_keeps_the_change_pending_and_the_card_reconnects()
 {
    rt().block_on(async {
        let b = bed("chan-deleg-race").await;
        b.console.channels.set_heartbeat_ms(2_000);
        let a = Card::new(&b.console, 0x75, 1);
        let node = a.node.to_text();
        let ca = h2_client(&b.server_cert, a.certified(a.chain.clone()));
        let record = || {
            let d = b
                .console
                .store()
                .read(|e| e.device(&node).cloned())
                .unwrap()
                .unwrap();
            (
                d.delegation_revision,
                d.delegated_actions,
                d.pending_delegation,
            )
        };
        let pending = Some(crate::store::PendingDelegation {
            approval: vec!["observe".to_owned(), "dev".to_owned()],
            proposed: 2,
        });

        // session A at 1: a live widening is sent on it; the card applies it, and its answer never comes
        let (_, sa, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut sa = sa.unwrap();
        handshake(&mut sa, &hello(&a, b.console_id, 1, BINDING)).await;
        let p = tokio::spawn(patch_actions(
            b.http.clone(),
            b.addr,
            b.token.clone(),
            node.clone(),
            1,
            r#"{"delegated_actions":["observe","dev"]}"#,
        ));
        let (_, req, u) = sa.update_request().await;
        assert_eq!((req.delegation_revision, u.proposed_revision.get()), (1, 2));

        // session B, whose HELLO raced the apply (at 1), supersedes A: the admin gets 202, the change pending
        let (_, sb, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut sb = sb.unwrap();
        handshake(&mut sb, &hello(&a, b.console_id, 1, BINDING)).await;
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 202, "{body}");

        // B sends the pending change at key 6 = 1; the card, at 2 already, refuses it as stale
        let (stream, req, u) = sb.update_request().await;
        assert_eq!((req.delegation_revision, u.proposed_revision.get()), (1, 2));
        sb.refuse(stream, &req, 409, con::CON_BINDING_STALE);
        // DENY: the session ends and the change stays pending (nothing proves it was not applied)
        let closed = tokio::time::timeout(Duration::from_secs(3), async {
            while sb.next_non_ping().await.is_some() {}
        })
        .await;
        assert!(
            closed.is_ok(),
            "session B closes after the ambiguous refusal"
        );
        assert_eq!(record(), (1, vec!["observe".to_owned()], pending.clone()));
        await_state(&b.http, b.addr, &b.token, &a.node, "disconnected").await;

        // ALLOW: the card reconnects at 2 without re-enrolment and the replay settles it
        let (_, sc, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut sc = sc.unwrap();
        let mut h = hello(&a, b.console_id, 1, BINDING);
        h.delegation_revision = 2;
        handshake(&mut sc, &h).await;
        let (stream, req, u) = sc.update_request().await;
        assert_eq!((req.delegation_revision, u.proposed_revision.get()), (2, 2));
        sc.answer(stream, &req, &[ActionGroup::Observe, ActionGroup::Dev], 2);
        sc.still_up().await;
        assert_eq!(
            record(),
            (2, vec!["observe".to_owned(), "dev".to_owned()], None)
        );
    });
}

/// #1244 review M1: a card that does not answer within the admin's HTTP deadline. The PATCH answers 202 with the change
/// pending before `REQUEST_DEADLINE` (never a dropped connection); the session keeps waiting for the card (its own ttl),
/// and the card's late answer is still stored, with the session up.
#[test]
fn channel_a_slow_card_gets_the_admin_a_202_before_the_http_deadline() {
    rt().block_on(async {
        let b = bed("chan-deleg-slow").await;
        // a silent card is not closed (3 x heartbeat) before the HTTP deadline: only the deadline is under test
        b.console.channels.set_heartbeat_ms(20_000);
        let a = Card::new(&b.console, 0x76, 1);
        let node = a.node.to_text();
        let ca = h2_client(&b.server_cert, a.certified(a.chain.clone()));
        let (_, s, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut s = s.unwrap();
        handshake(&mut s, &hello(&a, b.console_id, 1, BINDING)).await;
        let started = Instant::now();
        let p = tokio::spawn(patch_actions(
            b.http.clone(),
            b.addr,
            b.token.clone(),
            node.clone(),
            1,
            r#"{"delegated_actions":["observe","dev"]}"#,
        ));
        let (stream, req, _) = s.update_request().await;
        // the card is slow: the admin's answer comes first, before the HTTP deadline
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 202, "{body}");
        assert!(
            started.elapsed() < crate::api::REQUEST_DEADLINE,
            "answered in {:?}",
            started.elapsed()
        );
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["pending_delegation"]["proposed"], 2, "{body}");
        // the late answer is still stored, and the session stays up
        s.answer(stream, &req, &[ActionGroup::Observe, ActionGroup::Dev], 2);
        s.still_up().await;
        let d = b
            .console
            .store()
            .read(|e| e.device(&node).cloned())
            .unwrap()
            .unwrap();
        assert_eq!(
            (
                d.delegation_revision,
                d.delegated_actions,
                d.pending_delegation
            ),
            (2, vec!["observe".to_owned(), "dev".to_owned()], None)
        );
    });
}

/// WP-D1-01 plan PR 01a's crash property (SEAM-23 §3.21; owner ruling R-C3-2): a console killed between storing a
/// `con.delegation.update` and the card's answer loses and duplicates nothing. The killed console is its runtime
/// dropped (server, sessions and the administrator's PATCH with it); the restart is a second `prepare` of the same
/// state directory.
///
/// - Killed after the store commit and before the send (the change was stored while the card was offline): the
///   reopened store still holds the change, the card's next HELLO gets it exactly once (stream 1, `seq` 1, the one
///   `operation_key` of that binding and revision), the card's answer settles it, and the HELLO after that gets no
///   REQUEST.
/// - Killed after the send and before the answer (the card applied the change): the change was in the store before it
///   reached the card, the card's HELLO at the proposed revision is admitted, gets the replay with the same
///   `operation_key` as the lost send (so the card applies it once), its answer settles it, and the next HELLO gets no
///   REQUEST.
#[test]
#[allow(clippy::too_many_lines)]
fn channel_a_console_killed_before_the_answer_replays_its_stored_delegation_change_once() {
    type Snap = (u64, Vec<String>, Option<crate::store::PendingDelegation>);
    fn snap(c: &Console, node: &str) -> Snap {
        let d = c
            .store()
            .read(|e| e.device(node).cloned())
            .unwrap()
            .unwrap();
        (
            d.delegation_revision,
            d.delegated_actions.clone(),
            d.pending_delegation.clone(),
        )
    }
    let names = |x: &[&str]| x.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let pend = |x: &[&str], p: u64| {
        Some(crate::store::PendingDelegation {
            approval: x.iter().map(|s| (*s).to_owned()).collect(),
            proposed: p,
        })
    };
    let patch = |b: &Bed, node: &str, rev: u64, body: &str| {
        let (http, addr) = (b.http.clone(), b.addr);
        let req = format!(
            "PATCH /v1/system/registered-devices/{node} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {}\r\nif-match: \"r{rev}\"\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            b.token,
            body.len()
        );
        async move { ask(&http, addr, req).await.unwrap() }
    };
    let seed = |b: &Bed, node: &str| {
        b.console
            .store()
            .transact(|e| {
                let mut d = e.device(node).unwrap().clone();
                d.delegated_actions = vec!["observe".to_owned(), "dev".to_owned()];
                Ok::<_, ()>((vec![crate::store::Rec::Device(d)], ()))
            })
            .unwrap();
    };
    // the one operation_key of binding generation 1's revision 2 (send_update's shape)
    let key = || Some("con-delegation-g1-r2".to_owned());

    // 1. killed after the store commit, before the send
    let d = scratch("chan-crash-stored");
    let r1 = rt();
    let (card, console_id) = r1.block_on(async {
        let b = bed_at(&d, None).await;
        // every bed of this test runs at VIEW_HB_MS: the card answers no PING while the test reads the store, waits on
        // the PATCH or reopens the console between its frames; only the crash replay is under test, never R-C7's
        // silence. At `HB_MS` the console closed the silent card after 3 x 60 ms under fsync load (RST_STREAM CANCEL;
        // "PONG", "REQUEST" or "the PATCH waits for the card's answer": 12, 23 and 5 of 64 runs, 12 November 2026).
        // R-C7 keeps its own test at `HB_MS`
        b.console.channels.set_heartbeat_ms(VIEW_HB_MS);
        let a = Card::new(&b.console, 0x75, 1);
        let node = a.node.to_text();
        seed(&b, &node);
        let (st, body) = patch(&b, &node, 1, r#"{"delegated_actions":["observe"]}"#).await;
        assert_eq!(st, 202, "{body}");
        assert_eq!(
            snap(&b.console, &node),
            (1, names(&["observe", "dev"]), pend(&["observe"], 2))
        );
        (a, b.console_id)
    });
    r1.shutdown_background();
    let node = card.node.to_text();
    rt().block_on(async {
        let b = bed_at(&d, Some(console_id)).await;
        b.console.channels.set_heartbeat_ms(VIEW_HB_MS);
        assert_eq!(
            snap(&b.console, &node),
            (1, names(&["observe", "dev"]), pend(&["observe"], 2)),
            "reopened"
        );
        let ca = h2_client(&b.server_cert, card.certified(card.chain.clone()));
        let (_, s, _) = open(&ca, b.addr, &card.node, 1).await.unwrap();
        let mut s = s.unwrap();
        handshake(&mut s, &hello(&card, b.console_id, 1, BINDING)).await;
        let (stream, req, u) = s.update_request().await;
        assert_eq!(
            (
                stream,
                req.seq.get(),
                req.delegation_revision,
                u.proposed_revision.get()
            ),
            (1, 1, 1, 2)
        );
        assert_eq!(u.approval, vec![ActionGroup::Observe]);
        assert_eq!(req.operation_key, key());
        s.answer(stream, &req, &[ActionGroup::Observe], 2);
        // exactly once: the PONG is the console's next frame, not a second REQUEST
        s.still_up().await;
        assert_eq!(snap(&b.console, &node), (2, names(&["observe"]), None));
        drop(s);
        // a later HELLO at the settled revision gets no REQUEST
        await_state(&b.http, b.addr, &b.token, &card.node, "disconnected").await;
        let (_, s, _) = open(&ca, b.addr, &card.node, 1).await.unwrap();
        let mut s = s.unwrap();
        let mut h = hello(&card, b.console_id, 1, BINDING);
        h.delegation_revision = 2;
        handshake(&mut s, &h).await;
        s.still_up().await;
        assert_eq!(snap(&b.console, &node), (2, names(&["observe"]), None));
    });

    // 2. killed after the send, before the card's answer reached the store
    let d = scratch("chan-crash-sent");
    let r1 = rt();
    let (card, console_id, s, first) = r1.block_on(async {
        let b = bed_at(&d, None).await;
        b.console.channels.set_heartbeat_ms(VIEW_HB_MS);
        let a = Card::new(&b.console, 0x76, 1);
        let node = a.node.to_text();
        seed(&b, &node);
        let ca = h2_client(&b.server_cert, a.certified(a.chain.clone()));
        let (_, s, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut s = s.unwrap();
        handshake(&mut s, &hello(&a, b.console_id, 1, BINDING)).await;
        let p = tokio::spawn(patch(&b, &node, 1, r#"{"delegated_actions":["observe"]}"#));
        let (_, req, u) = s.update_request().await;
        assert_eq!(u.proposed_revision.get(), 2);
        // the store commit precedes the send: the card holds the REQUEST and the change is already stored
        assert_eq!(
            snap(&b.console, &node),
            (1, names(&["observe", "dev"]), pend(&["observe"], 2))
        );
        assert!(!p.is_finished(), "the PATCH waits for the card's answer");
        (a, b.console_id, s, req)
    });
    // the console dies with the card's session still open and the answer never sent
    r1.shutdown_background();
    drop(s);
    let node = card.node.to_text();
    assert_eq!(first.operation_key, key());
    rt().block_on(async {
        let b = bed_at(&d, Some(console_id)).await;
        b.console.channels.set_heartbeat_ms(VIEW_HB_MS);
        assert_eq!(
            snap(&b.console, &node),
            (1, names(&["observe", "dev"]), pend(&["observe"], 2)),
            "reopened"
        );
        let ca = h2_client(&b.server_cert, card.certified(card.chain.clone()));
        // the card applied it: its HELLO claims the proposed revision
        let (_, s, _) = open(&ca, b.addr, &card.node, 1).await.unwrap();
        let mut s = s.unwrap();
        let mut h = hello(&card, b.console_id, 1, BINDING);
        h.delegation_revision = 2;
        handshake(&mut s, &h).await;
        let (stream, req, u) = s.update_request().await;
        assert_eq!(
            (
                stream,
                req.seq.get(),
                req.delegation_revision,
                u.proposed_revision.get()
            ),
            (1, 1, 2, 2)
        );
        // the replay is the lost send's change under the lost send's key: the card's operation_key dedupe applies it once
        assert_eq!(
            (req.operation_key.clone(), u.approval.clone()),
            (first.operation_key.clone(), vec![ActionGroup::Observe])
        );
        assert_ne!(req.request_id, first.request_id);
        s.answer(stream, &req, &[ActionGroup::Observe], 2);
        s.still_up().await;
        assert_eq!(snap(&b.console, &node), (2, names(&["observe"]), None));
        drop(s);
        await_state(&b.http, b.addr, &b.token, &card.node, "disconnected").await;
        let (_, s, _) = open(&ca, b.addr, &card.node, 1).await.unwrap();
        let mut s = s.unwrap();
        handshake(&mut s, &h).await;
        s.still_up().await;
        assert_eq!(snap(&b.console, &node), (2, names(&["observe"]), None));
    });
}

impl Session {
    /// The console's next node-route REQUEST (WP-D1-02): its stream and envelope.
    async fn http_request(&mut self) -> (u64, ChannelRequest) {
        let (h, body) = tokio::time::timeout(Duration::from_secs(5), self.next_non_ping())
            .await
            .expect("a REQUEST in 5 s")
            .expect("REQUEST");
        assert_eq!(h.frame_type, FrameType::Request, "{h:?}");
        assert_eq!(h.stream_id % 2, 1, "console streams are odd");
        let req = ChannelRequest::decode(&body).unwrap();
        assert!(matches!(req.op, ChannelOp::Http { .. }), "{:?}", req.op);
        (h.stream_id, req)
    }

    /// The card's `status` RESPONSE to `req` with the JSON body `v`.
    fn json(&mut self, stream: u64, req: &ChannelRequest, status: u16, v: &serde_json::Value) {
        self.respond(
            stream,
            &ChannelResponse {
                request_id: req.request_id,
                http_status: status,
                error: None,
                headers: Vec::new(),
                operation_id: None,
                body: BodyDescriptor::Inline(serde_json::to_vec(v).unwrap()),
                critical_keys: Vec::new(),
            },
        );
    }
}

/// WP-D1-02 slice 1 over the live channel (SEAM-23 §3.12 step 10, §3.17, §3.18):
/// - DENY: a node-route call with no live session is `CON_CHANNEL_DISCONNECTED`, nothing sent.
/// - ALLOW: a call goes out as one REQUEST, `op = {method, path}` with its group, `operation_key`, allowlisted header,
///   inline body and target, and the card's RESPONSE reaches the caller unchanged.
/// - DENY: a call whose answer is lost (the card goes away) reaches its caller as an unknown outcome, never an answer.
/// - ALLOW, end to end: an administrator's `POST /v1/system/deployment-jobs` (through the router's action gate and its
///   `Idempotency-Key`) is run by the console's executor over the card's session: reserve, the session read, every
///   chunk once with its SHA-256, complete, then the verification read, and the job shows the card `staged` and the job
///   `completed`. Without the key the create is refused, nothing recorded.
#[test]
#[allow(clippy::too_many_lines)]
fn channel_a_node_route_call_and_a_deployment_job_run_over_the_live_session() {
    use crate::api::channel::HttpOp;
    use nv_stx_console_proto::envelope::{HttpMethod, RequestHeader};
    use nv_stx_mgmt_api::package::UPLOADS_PATH;

    rt().block_on(async {
        let b = bed("chan-deploy").await;
        b.console.channels.set_heartbeat_ms(2_000);
        let a = Card::new(&b.console, 0x7A, 1);
        let node = a.node.to_text();
        b.console
            .store()
            .transact(|e| {
                let mut d = e.device(&node).unwrap().clone();
                d.delegated_actions = vec!["observe".to_owned(), "packages".to_owned()];
                Ok::<_, ()>((vec![crate::store::Rec::Device(d)], ()))
            })
            .unwrap();
        let call = HttpOp {
            method: HttpMethod::Put,
            path: format!("{UPLOADS_PATH}/pu_x/chunks/0"),
            group: ActionGroup::Packages,
            operation_key: Some("ik_chan_deploy_0000000001".to_owned()),
            expected_revision: None,
            headers: vec![(RequestHeader::ChunkSha256, "ab".repeat(32))],
            body: b"bytes".to_vec(),
        };
        // DENY: no live session
        assert_eq!(
            b.console.channels.send_http(&node, call.clone()).err(),
            Some(con::CON_CHANNEL_DISCONNECTED)
        );

        // ALLOW: the call and its answer
        let ca = h2_client(&b.server_cert, a.certified(a.chain.clone()));
        let (_, s, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut s = s.unwrap();
        handshake(&mut s, &hello(&a, b.console_id, 1, BINDING)).await;
        let rx = b.console.channels.send_http(&node, call.clone()).unwrap();
        let (stream, req) = s.http_request().await;
        assert_eq!(
            req.op,
            ChannelOp::Http {
                method: HttpMethod::Put,
                path: call.path.clone(),
                query: None
            }
        );
        assert_eq!(
            (
                req.action_group,
                req.operation_key.clone(),
                req.headers.clone(),
                req.body.clone(),
                req.target
            ),
            (
                ActionGroup::Packages,
                call.operation_key.clone(),
                call.headers.clone(),
                BodyDescriptor::Inline(b"bytes".to_vec()),
                a.node
            )
        );
        s.json(stream, &req, 200, &serde_json::json!({"state": "open"}));
        let got = tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((got.request_id, got.http_status), (req.request_id, 200));

        // DENY: the answer is lost; the caller never sees one
        let rx = b.console.channels.send_http(&node, call.clone()).unwrap();
        let _ = s.http_request().await;
        s.send(
            FrameType::GoAway,
            &GoAway {
                last_accepted_stream: 0,
                reason: 0,
                retry_after_ms: 0,
            }
            .encode()
            .unwrap(),
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(5), rx)
                .await
                .unwrap()
                .is_err(),
            "a lost answer is an unknown outcome"
        );
        await_state(&b.http, b.addr, &b.token, &a.node, "disconnected").await;

        // the executor, end to end: a cached package (a verified PDK precheck) and a job created over HTTP
        let nvx: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
        let sha: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &nvx)
            .as_ref()
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        let artifact = format!("sha256:{sha}");
        let entry = crate::store::CacheEntry {
            artifact: artifact.clone(),
            stream_sha256: sha,
            size: nvx.len() as u64,
            kind: "provider".to_owned(),
            package_id: "demo".to_owned(),
            release_id: "demo-1".to_owned(),
            version: "0.1.0".to_owned(),
            precheck: crate::store::CorePrecheck {
                signature_status: "not_required_development".to_owned(),
                provenance_status: "unverified".to_owned(),
                development_only: true,
                trust_generation: 0,
                verified_at_unix_ms: 1,
                steps: (2..=14)
                    .map(|n| crate::store::CacheStep {
                        step: n,
                        result: if (5..=8).contains(&n) || n == 12 || n == 13 {
                            "not_evaluated"
                        } else {
                            "pass"
                        }
                        .to_owned(),
                        code: None,
                    })
                    .collect(),
            },
            visibility: "development".to_owned(),
            pinned_by: Vec::new(),
            source: "upload".to_owned(),
            uploaded_by: "pr_x".to_owned(),
            imported_at_unix_ms: 1,
            last_used_at_unix_ms: 1,
        };
        std::fs::write(b.console.cache_file(&artifact).unwrap(), &nvx).unwrap();
        b.console
            .store()
            .transact(|_| Ok::<_, ()>((vec![crate::store::Rec::Cache(entry)], ())))
            .unwrap();
        let body = serde_json::json!({"artifact": artifact, "targets": {"devices": [node]}, "action": "stage"})
            .to_string();
        let post = |key: Option<&str>| {
            let k = key.map_or_else(String::new, |k| format!("idempotency-key: {k}\r\n"));
            format!(
                "POST /v1/system/deployment-jobs HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {}\r\n{k}content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                b.token,
                body.len()
            )
        };
        // DENY: no Idempotency-Key, nothing recorded
        let (st, out) = ask(&b.http, b.addr, post(None)).await.unwrap();
        assert_eq!(
            (st, detail_code(&out).as_str()),
            (400, "ERR_IDEMPOTENCY_KEY_REQUIRED"),
            "{out}"
        );
        assert_eq!(b.console.store().read(|e| e.jobs.len()).unwrap(), 0);
        let (st, out) = ask(&b.http, b.addr, post(Some("ik_chan_deploy_0000000002")))
            .await
            .unwrap();
        assert_eq!(st, 201, "{out}");
        let dj = serde_json::from_str::<serde_json::Value>(&out).unwrap()["deployment_job_id"]
            .as_str()
            .unwrap()
            .to_owned();

        // the card: one upload session, served from memory until its verification read says verified
        let (_, s, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut s = s.unwrap();
        handshake(&mut s, &hello(&a, b.console_id, 1, BINDING)).await;
        let id = nv_stx_types::id::PackageUploadId::from_bytes([0x5A; 16])
            .unwrap()
            .to_text();
        let mut received: Vec<u8> = vec![0; nvx.len()];
        let mut end = 0u64;
        let mut state = "open";
        let mut chunks = Vec::new();
        loop {
            let (stream, req) = s.http_request().await;
            assert_eq!((req.action_group, req.target), (ActionGroup::Packages, a.node));
            let ChannelOp::Http { method, path, .. } = &req.op else {
                unreachable!()
            };
            let view = |state: &str, end: u64| {
                serde_json::json!({"upload_id": id, "state": state, "max_chunk_bytes": 262_144,
                                   "received": if end == 0 { serde_json::json!([]) } else { serde_json::json!([{"start": 0, "end": end}]) }})
            };
            let rest = path.strip_prefix(UPLOADS_PATH).unwrap();
            match (method, rest) {
                (HttpMethod::Post, "") => {
                    let r: serde_json::Value = serde_json::from_slice(req.body.bytes()).unwrap();
                    assert_eq!(r["expected_digest"].as_str(), Some(artifact.as_str()));
                    assert_eq!(r["total_size"].as_u64(), Some(nvx.len() as u64));
                    assert!(req.operation_key.is_some());
                    s.json(stream, &req, 201, &view(state, end));
                }
                (HttpMethod::Get, r) if r == format!("/{id}") => {
                    let done = state == "verified";
                    s.json(stream, &req, 200, &view(state, end));
                    if done {
                        break;
                    }
                }
                (HttpMethod::Put, r) => {
                    let off: usize = r
                        .strip_prefix(&format!("/{id}/chunks/"))
                        .unwrap()
                        .parse()
                        .unwrap();
                    let bytes = req.body.bytes();
                    let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
                    let want: String = sha.as_ref().iter().map(|x| format!("{x:02x}")).collect();
                    assert_eq!(req.headers, vec![(RequestHeader::ChunkSha256, want)]);
                    assert!(req.operation_key.is_some());
                    assert_eq!(off as u64, end, "chunks in order, none resent");
                    received[off..off + bytes.len()].copy_from_slice(bytes);
                    end += bytes.len() as u64;
                    chunks.push(off);
                    s.json(stream, &req, 200, &view(state, end));
                }
                (HttpMethod::Post, r) if r == format!("/{id}/complete") => {
                    assert_eq!(end, nvx.len() as u64);
                    state = "verified";
                    s.json(stream, &req, 202, &view("completing", end));
                }
                other => panic!("unexpected call {other:?}"),
            }
        }
        assert_eq!(received, nvx, "the card got the cached bytes unchanged");
        assert_eq!(chunks.len(), nvx.len().div_ceil(60 * 1024));
        let until = Instant::now() + Duration::from_secs(5);
        let get = format!(
            "GET /v1/system/deployment-jobs/{dj} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {}\r\n\r\n",
            b.token
        );
        loop {
            let (st, out) = ask(&b.http, b.addr, get.clone()).await.unwrap();
            assert_eq!(st, 200, "{out}");
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            if v["state"] == "completed" {
                assert_eq!(v["devices"][0]["state"], "staged", "{out}");
                assert_eq!(v["devices"][0]["upload_id"].as_str(), Some(id.as_str()));
                break;
            }
            assert!(Instant::now() < until, "never completed: {out}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
}

/// WP-D1-02 task 6 (SEAM-23 §3.10.1, §3.19): the live session's view carries what the card's HELLO said about its
/// core, keys 14-16 and 21 (process, loaded core, core generation, pending operations), which a core-upgrade job reads
/// after the card's restart. DENY: no session, no view. ALLOW: a new HELLO (a restarted process) replaces the view.
#[test]
fn channel_the_session_view_carries_the_hellos_core_and_pending_operations() {
    use nv_stx_console_proto::hello::PendingOperation;
    use nv_stx_types::id::OperationId;

    rt().block_on(async {
        let b = bed("chan-core-hello").await;
        let a = Card::new(&b.console, 0x7C, 1);
        let node = a.node.to_text();
        assert!(b.console.channels.observed(&node).is_none());
        let op = OperationId::from_bytes([0x31; 16]).unwrap();
        let mut h = hello(&a, b.console_id, 1, BINDING);
        h.loaded_core = ArtifactDigest([0x5c; 32]);
        h.core_generation = 7;
        h.process = ProcessInstance {
            boot_id: [3; 16],
            start_counter: 4,
        };
        h.pending_operations = vec![PendingOperation {
            op_id: op,
            idempotency_key: "ik_core_hello_000000001".to_owned(),
            state: 9,
        }];
        let ca = h2_client(&b.server_cert, a.certified(a.chain.clone()));
        let (_, s, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut s = s.unwrap();
        handshake(&mut s, &h).await;
        let o = b.console.channels.observed(&node).expect("a live session");
        assert_eq!(
            (
                o.loaded_core,
                o.core_generation,
                o.process,
                o.pending_operations
            ),
            (h.loaded_core, 7, h.process, vec![op])
        );

        // the restarted process dials again: its HELLO is the view now
        let mut h2 = hello(&a, b.console_id, 1, BINDING);
        h2.loaded_core = ArtifactDigest([0x6d; 32]);
        h2.core_generation = 8;
        h2.process.start_counter = 5;
        let (_, s2, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut s2 = s2.unwrap();
        handshake(&mut s2, &h2).await;
        let o = b.console.channels.observed(&node).expect("a live session");
        assert_eq!(
            (o.loaded_core, o.core_generation, o.process.start_counter),
            (ArtifactDigest([0x6d; 32]), 8, 5)
        );
        assert!(o.pending_operations.is_empty());
        drop((s, s2));
    });
}

/// WP-D3-29 t6b (SEAM-23 owner rulings RE-1, RE-5, RE-6): an admitted HELLO's role facts (key 20.3's known
/// `DeploymentRole` names, each once in code order, and key 20.4) are stored on the device record and shown by the
/// item and list views; a HELLO that changes nothing writes nothing (the stored `roles_as_of` stays as it was), and
/// one that drops the source is stored. A card whose HELLO reports no role fact shows `roles: []`, `role_assignment:
/// false` and no `roles_as_of`.
#[test]
fn channel_a_hellos_role_facts_are_stored_when_they_change_and_shown_in_the_device_views() {
    use nv_stx_console_proto::hello::RoleReadiness;
    use nv_stx_types::topology::DeploymentRole;

    rt().block_on(async {
        let b = bed("chan-role-facts").await;
        b.console.channels.set_heartbeat_ms(VIEW_HB_MS);
        let a = Card::new(&b.console, 0xB7, 1);
        let node = a.node.to_text();
        let stored = || {
            b.console
                .store()
                .read(|e| e.device(&node).cloned())
                .unwrap()
                .unwrap()
        };
        let ca = h2_client(&b.server_cert, a.certified(a.chain.clone()));

        // no role fact: nothing stored, the views say so
        let (_, s0, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut s0 = s0.unwrap();
        handshake(&mut s0, &hello(&a, b.console_id, 1, BINDING)).await;
        let d = stored();
        assert!(d.observed_roles.is_empty() && !d.role_assignment);
        assert_eq!(d.roles_as_of_unix_ms, None);
        let (item, entry) = views(&b.http, b.addr, &b.token, &a.node).await;
        assert_eq!(item["roles"], serde_json::json!([]), "{item}");
        assert_eq!(item["role_assignment"], false);
        assert!(item.get("roles_as_of").is_none(), "{item}");
        assert_eq!(entry["roles"], item["roles"]);
        drop(s0);

        // a source and roles: stored deduplicated in code order, an unknown name left out
        let role = |r: &str| RoleReadiness {
            role: r.to_owned(),
            state: 1,
        };
        let mut h = hello(&a, b.console_id, 1, BINDING);
        h.readiness.role_assignment = true;
        h.readiness.roles = vec![
            role(DeploymentRole::Storage.as_str()),
            role("future-role"),
            role(DeploymentRole::Ingress.as_str()),
            role(DeploymentRole::Storage.as_str()),
        ];
        let (_, s1, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut s1 = s1.unwrap();
        handshake(&mut s1, &h).await;
        let d = stored();
        assert_eq!(d.observed_roles, ["ingress", "storage"]);
        assert!(d.role_assignment);
        assert!(d.roles_as_of_unix_ms.is_some());
        let (item, entry) = views(&b.http, b.addr, &b.token, &a.node).await;
        assert_eq!(
            item["roles"],
            serde_json::json!(["ingress", "storage"]),
            "{item}"
        );
        assert_eq!(item["role_assignment"], true);
        assert!(item["roles_as_of"].is_string(), "{item}");
        assert_eq!(
            (&entry["roles"], &entry["role_assignment"]),
            (&item["roles"], &item["role_assignment"])
        );
        drop(s1);

        // the same facts again: no write (a marker put on the stored as_of survives the HELLO)
        let mut marked = stored();
        marked.roles_as_of_unix_ms = Some(1);
        let r: Result<(), crate::store::TxnError<()>> = b
            .console
            .store()
            .transact(|_| Ok((vec![crate::store::Rec::Device(marked)], ())));
        assert!(r.is_ok());
        let (_, s2, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut s2 = s2.unwrap();
        handshake(&mut s2, &h).await;
        assert_eq!(
            stored().roles_as_of_unix_ms,
            Some(1),
            "an unchanged HELLO writes nothing"
        );
        drop(s2);

        // the source dropped (roles still listed): stored, so jobs treat the card as one without a source
        h.readiness.role_assignment = false;
        let (_, s3, _) = open(&ca, b.addr, &a.node, 1).await.unwrap();
        let mut s3 = s3.unwrap();
        handshake(&mut s3, &h).await;
        let d = stored();
        assert!(!d.role_assignment);
        assert_eq!(d.observed_roles, ["ingress", "storage"]);
        assert_ne!(d.roles_as_of_unix_ms, Some(1));
        let (item, _) = views(&b.http, b.addr, &b.token, &a.node).await;
        assert_eq!(item["role_assignment"], false, "{item}");
        drop(s3);
    });
}

/// WP-D1-01 T6b: marks `node` delegated `dev` (the registry write T5b's PATCH makes once the card answers).
fn delegate_dev(console: &Console, node: &NodeId) {
    use crate::store::{Rec, RegisteredDevice};
    let n = node.to_text();
    console
        .store()
        .transact(|e| {
            let d = e.device(&n).unwrap().clone();
            Ok::<_, ()>((
                vec![Rec::Device(RegisteredDevice {
                    delegated_actions: vec!["observe".to_owned(), "dev".to_owned()],
                    ..d
                })],
                (),
            ))
        })
        .unwrap();
}

/// A JSON request over HTTP/1.1 with the administrator's session.
fn admin_req(method: &str, path: &str, token: &str, body: &str) -> String {
    format!(
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// Creates a development session over `card` as the bed's administrator; its `ds_…`.
async fn dev_session(b: &Bed, card: &NodeId) -> String {
    let body = serde_json::json!({
        "cards": [card.to_text()],
        "workspace": "ws-t6b",
        "permitted_operations": ["dev.capabilities.get"],
        "external_test_endpoints": ["https://s3.test.local:9000"],
    })
    .to_string();
    let (st, body) = ask(
        &b.http,
        b.addr,
        admin_req("POST", "/dev/v1/sessions", &b.token, &body),
    )
    .await
    .unwrap();
    assert_eq!(st, 201, "{body}");
    serde_json::from_str::<serde_json::Value>(&body).unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// `POST /dev/v1/sessions/{ds}/start`: the status and the body.
async fn start_session(b: &Bed, ds: &str) -> (u16, String) {
    ask(
        &b.http,
        b.addr,
        admin_req(
            "POST",
            &format!("/dev/v1/sessions/{ds}/start"),
            &b.token,
            "",
        ),
    )
    .await
    .unwrap()
}

/// `GET /dev/v1/sessions/{ds}`.
async fn session_view(b: &Bed, ds: &str) -> serde_json::Value {
    let (st, body) = ask(
        &b.http,
        b.addr,
        format!(
            "GET /dev/v1/sessions/{ds} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {}\r\n\r\n",
            b.token
        ),
    )
    .await
    .unwrap();
    assert_eq!(st, 200, "{body}");
    serde_json::from_str(&body).unwrap()
}

/// The C1 records of `kind`.
fn records(b: &Bed, kind: &str) -> Vec<crate::store::tests::C1View> {
    b.console
        .store()
        .read(crate::store::tests::c1_view)
        .unwrap()
        .into_iter()
        .filter(|v| v.kind == kind)
        .collect()
}

/// A HELLO of `card` offering `channel.dev` or not, in `mode` at development epoch `epoch`.
fn dev_hello(card: &Card, b: &Bed, g: u64, dev: bool, mode: ModeCode, epoch: u64) -> Hello {
    let mut h = hello(card, b.console_id, g, BINDING);
    if dev {
        h.features_supported = h.features_supported.with(feature::CHANNEL_DEV);
    }
    h.mode = mode;
    h.development_epoch = NonZeroU64::new(epoch).unwrap();
    h
}

/// Opens a session of `card` and completes the handshake with `h`; the open session.
async fn connect(b: &Bed, card: &Card, g: u64, h: &Hello) -> Session {
    let c = h2_client(&b.server_cert, card.certified(card.chain.clone()));
    let (st, s, body) = open(&c, b.addr, &card.node, g).await.expect("h2 session");
    assert_eq!(st, 200, "{body}");
    let mut s = s.unwrap();
    handshake(&mut s, h).await;
    s
}

/// WP-D1-01 T6b, `POST /dev/v1/sessions/{ds}/start` (nv-stx3's rulings, 8 November 2026). DENY, each with nothing
/// written (the session stays `created`, unpinned, and no `con.dev_session.started` record): no live channel
/// `CON_CHANNEL_DISCONNECTED`; a live session without `channel.dev` `CON_ACTION_NOT_DELEGATED`; a live session with it
/// in `Production` `CON_MODE_EPOCH_STALE`; another administrator's session the concealed 404. ALLOW: the owner's start
/// with the card's current session in `Development` pins its epoch, turns `active` and writes one
/// `con.dev_session.started` (action 23); a repeat answers it unchanged and writes no second record.
#[test]
#[allow(clippy::too_many_lines)]
fn dev_session_start_is_refused_on_each_code_and_allowed_when_all_pass() {
    use crate::store::{DevSession, DevSessionState, Rec};
    use nv_stx_types::id::{DevSessionId, PrincipalId};
    rt().block_on(async {
        let b = bed("chan-dev-start").await;
        // the card answers no PING between its HELLO and the starts that need its live session: only the start checks
        // are under test, never R-C7's silence. At `HB_MS` the console closed the silent card after 3 x 60 ms on a
        // loaded builder and the start found no live session (504 CON_CHANNEL_DISCONNECTED: 103 of 200 runs on a
        // shared 64-bed runtime, 12 November 2026; the same window as the delegation re-check's, #1979). R-C7 keeps
        // its own test at `HB_MS`
        b.console.channels.set_heartbeat_ms(20_000);
        let g = 3;
        let card = Card::new(&b.console, 0x48, g);
        delegate_dev(&b.console, &card.node);
        let ds = dev_session(&b, &card.node).await;
        let unstarted = session_view(&b, &ds).await;
        assert_eq!(unstarted["state"], "created");
        let refused = |st: u16, body: &str, want: (u16, &str)| {
            assert_eq!((st, detail_code(body).as_str()), want, "{body}");
        };

        // DENY: no live channel
        let (st, body) = start_session(&b, &ds).await;
        refused(st, &body, (504, "CON_CHANNEL_DISCONNECTED"));
        assert_eq!(session_view(&b, &ds).await, unstarted);

        // DENY: a live session without channel.dev (the card offers channel.core only)
        let _s1 = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, false, ModeCode::Development, 5),
        )
        .await;
        let (st, body) = start_session(&b, &ds).await;
        refused(st, &body, (403, "CON_ACTION_NOT_DELEGATED"));
        assert_eq!(session_view(&b, &ds).await, unstarted);

        // DENY: channel.dev enabled, but the card's current session says Production
        let _s2 = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, true, ModeCode::Production, 5),
        )
        .await;
        let (st, body) = start_session(&b, &ds).await;
        refused(st, &body, (409, "CON_MODE_EPOCH_STALE"));
        assert_eq!(session_view(&b, &ds).await, unstarted);

        // DENY: another administrator's session over the same card, otherwise startable (owner check first)
        let other = DevSessionId::from_bytes([0x5b; 16]).unwrap().to_text();
        let theirs = DevSession {
            id: other.clone(),
            created_by: PrincipalId::from_bytes([0x5a; 16]).unwrap().to_text(),
            ..b.console
                .store()
                .read(|e| e.session(&ds).cloned())
                .unwrap()
                .unwrap()
        };
        b.console
            .store()
            .transact(|_| Ok::<_, ()>((vec![Rec::Session(theirs)], ())))
            .unwrap();
        let _s3 = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, true, ModeCode::Development, 5),
        )
        .await;
        let (st, body) = start_session(&b, &other).await;
        assert_eq!((st, detail_code(&body)), (404, String::new()), "{body}");
        let (st, body) = start_session(&b, "ds_unknown").await;
        assert_eq!((st, detail_code(&body)), (404, String::new()), "{body}");
        assert_eq!(
            b.console
                .store()
                .read(|e| e.session(&other).map(|x| x.state))
                .unwrap(),
            Some(DevSessionState::Created)
        );
        assert!(records(&b, "con.dev_session.started").is_empty());

        // ALLOW: the owner's start pins epoch 5 from the current session's HELLO
        let (st, body) = start_session(&b, &ds).await;
        assert_eq!(st, 200, "{body}");
        let started: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(started["state"], "active");
        assert_eq!(
            started["development_epochs"],
            serde_json::json!([{"node_id": card.node.to_text(), "development_epoch": "5"}])
        );
        assert_eq!(session_view(&b, &ds).await, started);
        let r = records(&b, "con.dev_session.started");
        assert_eq!(r.len(), 1);
        let ds_bytes = DevSessionId::parse_text(&ds).unwrap();
        assert_eq!(
            (
                r[0].action,
                r[0].principal.is_some(),
                r[0].node.as_deref(),
                r[0].resource_kind.as_str(),
                r[0].resource_id.as_slice(),
                r[0].denied.as_deref(),
            ),
            (
                crate::api::audit::ACTION_DEV_SESSIONS_START,
                true,
                None,
                "development_session",
                ds_bytes.as_bytes().as_slice(),
                None
            )
        );

        // a repeat answers the active session unchanged: no re-pin, no second record
        let (st, body) = start_session(&b, &ds).await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            started
        );
        assert_eq!(records(&b, "con.dev_session.started").len(), 1);
    });
}

/// WP-D1-01 T6b epoch fencing (SEAM-23 §3.20.1; nv-stx3's rulings, 8 November 2026). PRESERVE: a new HELLO at the
/// pinned epoch in `Development` and a lost channel leave the session `active` with no record. DENY: a HELLO at
/// another epoch invalidates it before the HELLO_ACK, with one `con.dev_session.invalidated` (system actor, action
/// 24, details node / pinned / observed epoch / observed mode); a HELLO out of `Development` at the pinned epoch
/// invalidates a session pinned there too.
#[test]
fn dev_session_fence_invalidates_on_an_epoch_change_and_keeps_the_session_on_the_same_epoch() {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    rt().block_on(async {
        let b = bed("chan-dev-fence").await;
        // the card answers no PING between its HELLO and the starts and views that need its live session: only the
        // epoch fence is under test, never R-C7's silence. At `HB_MS` the console closed the silent card after
        // 3 x 60 ms on a loaded builder (504 CON_CHANNEL_DISCONNECTED: 45 of 200 runs on a shared 64-bed runtime,
        // 12 November 2026; the same window as the delegation re-check's, #1979). R-C7 keeps its own test at `HB_MS`
        b.console.channels.set_heartbeat_ms(20_000);
        let g = 3;
        let card = Card::new(&b.console, 0x49, g);
        delegate_dev(&b.console, &card.node);
        let at = |mode, epoch| dev_hello(&card, &b, g, true, mode, epoch);
        let ds = dev_session(&b, &card.node).await;
        let s = connect(&b, &card, g, &at(ModeCode::Development, 5)).await;
        let (st, body) = start_session(&b, &ds).await;
        assert_eq!(st, 200, "{body}");

        // PRESERVE: a new session at the same epoch, then the channel lost
        let s2 = connect(&b, &card, g, &at(ModeCode::Development, 5)).await;
        assert_eq!(session_view(&b, &ds).await["state"], "active");
        drop((s, s2));
        await_state(&b.http, b.addr, &b.token, &card.node, "disconnected").await;
        assert_eq!(session_view(&b, &ds).await["state"], "active");
        assert!(records(&b, "con.dev_session.invalidated").is_empty());

        // DENY: the card's HELLO says epoch 6; the session is invalidated by the time the HELLO_ACK arrives
        let _s3 = connect(&b, &card, g, &at(ModeCode::Development, 6)).await;
        assert_eq!(session_view(&b, &ds).await["state"], "invalidated");
        let details = |v: &crate::store::tests::C1View| {
            let Some(Details::ConDevSessionInvalidated(x)) =
                v.event.details.as_ref().and_then(|d| d.details.clone())
            else {
                panic!("con.dev_session.invalidated without its details");
            };
            (
                v.action,
                v.principal.clone(),
                v.resource_kind.clone(),
                x.node_id,
                x.pinned_epoch,
                x.observed_epoch,
                x.observed_mode,
            )
        };
        let r = records(&b, "con.dev_session.invalidated");
        assert_eq!(r.len(), 1);
        assert_eq!(
            details(&r[0]),
            (
                crate::api::audit::ACTION_DEV_SESSIONS_INVALIDATE,
                None,
                "development_session".to_owned(),
                card.node.as_bytes().to_vec(),
                5,
                6,
                2
            )
        );
        // an invalidated session is dead: start is the concealed 404
        let (st, _) = start_session(&b, &ds).await;
        assert_eq!(st, 404);

        // DENY: a session pinned at 6, then a HELLO in Production at 6
        let ds2 = dev_session(&b, &card.node).await;
        let (st, body) = start_session(&b, &ds2).await;
        assert_eq!(st, 200, "{body}");
        let _s4 = connect(&b, &card, g, &at(ModeCode::Production, 6)).await;
        assert_eq!(session_view(&b, &ds2).await["state"], "invalidated");
        let r = records(&b, "con.dev_session.invalidated");
        assert_eq!(r.len(), 2);
        assert_eq!(
            (details(&r[1]).4, details(&r[1]).5, details(&r[1]).6),
            (6, 6, 0)
        );
    });
}

/// WP-D1-01 T6c: sets `node`'s delegated actions in the registry (an applied narrowing or widening).
fn set_delegation(console: &Console, node: &NodeId, actions: &[&str]) {
    use crate::store::{Rec, RegisteredDevice};
    let n = node.to_text();
    console
        .store()
        .transact(|e| {
            let d = e.device(&n).unwrap().clone();
            Ok::<_, ()>((
                vec![Rec::Device(RegisteredDevice {
                    delegated_actions: actions.iter().map(|a| (*a).to_owned()).collect(),
                    ..d
                })],
                (),
            ))
        })
        .unwrap();
}

/// WP-D1-01 T6c (the XO's T6b MED): `start` re-checks the registry's `dev` delegation. DENY: a card whose delegation
/// was narrowed to `observe` after create, with its channel otherwise startable, is `CON_ACTION_NOT_DELEGATED` with
/// nothing written. ALLOW: delegated `dev` again, the same start pins and turns `active`.
#[test]
fn dev_session_start_is_refused_when_the_dev_delegation_was_revoked_after_create() {
    rt().block_on(async {
        let b = bed("chan-dev-start-deleg").await;
        // the card answers no PING between its HELLO and the second start: only the delegation re-check is under test,
        // never R-C7's silence. At `HB_MS` the console closed the silent card after 3 x 60 ms, and on a loaded builder
        // the ALLOW start found no live session (504 CON_CHANNEL_DISCONNECTED: train run 261; 178 of 200 runs under a
        // 64-wide load, 12 November 2026). R-C7 keeps its own test at `HB_MS`
        b.console.channels.set_heartbeat_ms(20_000);
        let g = 3;
        let card = Card::new(&b.console, 0x4a, g);
        delegate_dev(&b.console, &card.node);
        let ds = dev_session(&b, &card.node).await;
        let unstarted = session_view(&b, &ds).await;
        let _s = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, true, ModeCode::Development, 5),
        )
        .await;
        set_delegation(&b.console, &card.node, &["observe"]);
        let (st, body) = start_session(&b, &ds).await;
        assert_eq!(
            (st, detail_code(&body).as_str()),
            (403, "CON_ACTION_NOT_DELEGATED"),
            "{body}"
        );
        assert_eq!(session_view(&b, &ds).await, unstarted);
        assert!(records(&b, "con.dev_session.started").is_empty());
        set_delegation(&b.console, &card.node, &["observe", "dev"]);
        let (st, body) = start_session(&b, &ds).await;
        assert_eq!(st, 200, "{body}");
        assert_eq!(session_view(&b, &ds).await["state"], "active");
    });
}

/// `GET /dev/v1/sessions/{ds}/cards/{node}/capabilities` as the bed's administrator, from a task the test can await
/// while the card answers.
async fn get_capabilities(
    http: tokio_rustls::TlsConnector,
    addr: SocketAddr,
    token: String,
    ds: String,
    node: String,
) -> (u16, String) {
    ask(
        &http,
        addr,
        format!(
            "GET /dev/v1/sessions/{ds}/cards/{node}/capabilities HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\r\n"
        ),
    )
    .await
    .unwrap()
}

impl Session {
    /// The console's next REQUEST, a `dev.capabilities.get`.
    async fn dev_request(&mut self) -> (u64, ChannelRequest) {
        self.dev_request_of(nv_stx_console_proto::envelope::DEV_CAPABILITIES_GET_OP)
            .await
    }

    /// The console's next REQUEST, the `dev.*` op `op`.
    async fn dev_request_of(&mut self, op: &str) -> (u64, ChannelRequest) {
        let (h, body) = tokio::time::timeout(Duration::from_secs(5), self.next_non_ping())
            .await
            .expect("a REQUEST in 5 s")
            .expect("REQUEST");
        assert_eq!(h.frame_type, FrameType::Request, "{h:?}");
        let req = ChannelRequest::decode(&body).unwrap();
        assert_eq!(req.op, ChannelOp::Named(op.to_owned()));
        (h.stream_id, req)
    }
}

/// WP-D1-01 T6c, `GET D/cards/{node_id}/capabilities` (nv-stx3's rulings). ALLOW: the owner of the active session,
/// for the card it pinned, over the card's live channel: the console sends `dev.capabilities.get` (group `dev`, no
/// operation key, key 14 = this card, g, the caller, the session, the pinned epoch 5, both TTLs 5 s) and returns the
/// card's answer as `{ops, debug, faults}`; no C1 record. DENY, each before anything is sent: another
/// administrator's session, a card the session did not pin, an unknown or not-started session (the concealed 404);
/// no live channel (`CON_CHANNEL_DISCONNECTED`). The card's refusal passes through with its code; an unanswered read is
/// `CON_REQUEST_EXPIRED` and the session stays up, its late answer dropped.
#[test]
#[allow(clippy::too_many_lines)]
fn dev_capabilities_reach_the_pinned_card_for_the_owner_and_pass_its_answer_through() {
    use crate::store::{DevSession, Rec};
    use nv_stx_console_proto::envelope::DevCapabilities;
    use nv_stx_types::id::{DevSessionId, PrincipalId};
    rt().block_on(async {
        let b = bed("chan-dev-caps").await;
        // the card answers no PING while a read waits: only the read's TTL is under test, never R-C7's silence
        b.console.channels.set_heartbeat_ms(20_000);
        let g = 3;
        let card = Card::new(&b.console, 0x4b, g);
        let other_card = Card::new(&b.console, 0x4c, g);
        delegate_dev(&b.console, &card.node);
        let node = card.node.to_text();
        let caps = |ds: &str, n: &str| {
            tokio::spawn(get_capabilities(
                b.http.clone(),
                b.addr,
                b.token.clone(),
                ds.to_owned(),
                n.to_owned(),
            ))
        };
        let ds = dev_session(&b, &card.node).await;
        let mut s = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, true, ModeCode::Development, 5),
        )
        .await;

        // DENY: not started yet (no pins): the concealed 404, nothing sent
        let (st, _) = caps(&ds, &node).await.unwrap();
        assert_eq!(st, 404);
        let (st, body) = start_session(&b, &ds).await;
        assert_eq!(st, 200, "{body}");
        let c1_before = b
            .console
            .store()
            .read(crate::store::tests::c1_view)
            .unwrap()
            .len();

        // ALLOW
        let p = caps(&ds, &node);
        let (stream, req) = s.dev_request().await;
        let d = req.dev.clone().expect("key 14");
        let owner = b
            .console
            .store()
            .read(|e| e.session(&ds).map(|x| x.created_by.clone()))
            .unwrap()
            .unwrap();
        assert_eq!(
            (
                req.action_group,
                req.operation_key.is_none(),
                req.ttl_ms,
                d.node_id,
                d.binding_generation.get(),
                d.principal.to_text(),
                d.dev_session_id.to_text(),
                d.development_epoch.get(),
                d.grant_id,
                d.ttl_ms,
            ),
            (
                ActionGroup::Dev,
                true,
                5_000,
                card.node,
                g,
                owner,
                ds.clone(),
                5,
                None,
                5_000
            )
        );
        let answer = DevCapabilities {
            ops: vec!["dev.capabilities.get".to_owned()],
            ..DevCapabilities::default()
        };
        s.respond(
            stream,
            &ChannelResponse {
                request_id: req.request_id,
                http_status: 200,
                error: None,
                headers: Vec::new(),
                operation_id: None,
                body: BodyDescriptor::Inline(answer.encode().unwrap()),
                critical_keys: Vec::new(),
            },
        );
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"ops": ["dev.capabilities.get"], "debug": [], "faults": []})
        );

        // the card's refusal passes through with its code
        let p = caps(&ds, &node);
        let (stream, req) = s.dev_request().await;
        s.refuse(stream, &req, 409, con::CON_MODE_EPOCH_STALE);
        let (st, body) = p.await.unwrap();
        assert_eq!(
            (st, detail_code(&body).as_str()),
            (409, "CON_MODE_EPOCH_STALE"),
            "{body}"
        );

        // DENY: another administrator's session over the same card, a card the session did not pin, an unknown one
        let theirs = DevSessionId::from_bytes([0x5c; 16]).unwrap().to_text();
        let x = b
            .console
            .store()
            .read(|e| e.session(&ds).cloned())
            .unwrap()
            .unwrap();
        b.console
            .store()
            .transact(|_| {
                Ok::<_, ()>((
                    vec![Rec::Session(DevSession {
                        id: theirs.clone(),
                        created_by: PrincipalId::from_bytes([0x5a; 16]).unwrap().to_text(),
                        ..x
                    })],
                    (),
                ))
            })
            .unwrap();
        for (d, n) in [
            (theirs.as_str(), node.as_str()),
            (ds.as_str(), other_card.node.to_text().as_str()),
            ("ds_unknown", node.as_str()),
        ] {
            let (st, body) = caps(d, n).await.unwrap();
            assert_eq!((st, detail_code(&body)), (404, String::new()), "{d} {n}");
        }
        // reads are not audited
        assert_eq!(
            b.console
                .store()
                .read(crate::store::tests::c1_view)
                .unwrap()
                .len(),
            c1_before
        );

        // an unanswered read: CON_REQUEST_EXPIRED after the TTL; the session stays up and drops the late answer
        let p = caps(&ds, &node);
        let (stream, req) = s.dev_request().await;
        let (st, body) = p.await.unwrap();
        assert_eq!(detail_code(&body), "CON_REQUEST_EXPIRED", "{st} {body}");
        s.refuse(stream, &req, 409, con::CON_MODE_EPOCH_STALE);
        s.still_up().await;

        // DENY: no live channel
        drop(s);
        await_state(&b.http, b.addr, &b.token, &card.node, "disconnected").await;
        let (st, body) = caps(&ds, &node).await.unwrap();
        assert_eq!(
            (st, detail_code(&body).as_str()),
            (504, "CON_CHANNEL_DISCONNECTED"),
            "{body}"
        );
    });
}

/// WP-D1-01 T6d, `GET D/cards/{node_id}/state` (nv-stx3's ruling (5)). ALLOW: the owner's active session, for the card
/// it pinned: the console sends `dev.state.snapshot` (group `dev`, no operation key, key 14 at the pinned epoch) and
/// renders the card's dCBOR uints as decimal strings (exact at `u64::MAX`), the mode as its `NodeMode` name and the
/// loaded core as `sha256:<hex>`, or `null` without one. DENY: a card the session did not pin (the concealed 404),
/// nothing sent.
#[test]
#[allow(clippy::too_many_lines)]
fn dev_state_reaches_the_pinned_card_and_renders_u64s_as_decimal_strings() {
    use nv_stx_console_proto::envelope::{DEV_STATE_SNAPSHOT_OP, DevStateSnapshot};
    use nv_stx_types::ArtifactDigest;
    rt().block_on(async {
        let b = bed("chan-dev-state").await;
        b.console.channels.set_heartbeat_ms(20_000);
        let g = 3;
        let card = Card::new(&b.console, 0x4d, g);
        let other = Card::new(&b.console, 0x4e, g);
        delegate_dev(&b.console, &card.node);
        let node = card.node.to_text();
        let ds = dev_session(&b, &card.node).await;
        let mut s = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, true, ModeCode::Development, 5),
        )
        .await;
        let (st, body) = start_session(&b, &ds).await;
        assert_eq!(st, 200, "{body}");
        let read = |n: String| {
            let (http, addr, token, ds) = (b.http.clone(), b.addr, b.token.clone(), ds.clone());
            tokio::spawn(async move {
                ask(
                    &http,
                    addr,
                    format!(
                        "GET /dev/v1/sessions/{ds}/cards/{n}/state HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\r\n"
                    ),
                )
                .await
                .unwrap()
            })
        };
        let snapshot = DevStateSnapshot {
            binding_generation: NonZeroU64::new(g).unwrap(),
            credential_generation: NonZeroU64::MIN,
            delegation_revision: 2,
            key_epoch: 1,
            mode: ModeCode::Development,
            development_epoch: NonZeroU64::new(5).unwrap(),
            journal_high_seq: u64::MAX,
            loaded_core: Some(ArtifactDigest([0xab; 32])),
            critical_keys: Vec::new(),
        };
        for (x, core) in [
            (
                snapshot.clone(),
                serde_json::json!(format!("sha256:{}", "ab".repeat(32))),
            ),
            (
                DevStateSnapshot {
                    loaded_core: None,
                    ..snapshot
                },
                serde_json::Value::Null,
            ),
        ] {
            let p = read(node.clone());
            let (stream, req) = s.dev_request_of(DEV_STATE_SNAPSHOT_OP).await;
            let d = req.dev.clone().expect("key 14");
            assert_eq!(
                (
                    req.action_group,
                    req.operation_key.is_none(),
                    d.node_id,
                    d.development_epoch.get()
                ),
                (ActionGroup::Dev, true, card.node, 5)
            );
            s.respond(
                stream,
                &ChannelResponse {
                    request_id: req.request_id,
                    http_status: 200,
                    error: None,
                    headers: Vec::new(),
                    operation_id: None,
                    body: BodyDescriptor::Inline(x.encode().unwrap()),
                    critical_keys: Vec::new(),
                },
            );
            let (st, body) = p.await.unwrap();
            assert_eq!(st, 200, "{body}");
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&body).unwrap(),
                serde_json::json!({
                    "binding_generation": "3",
                    "credential_generation": "1",
                    "delegation_revision": "2",
                    "key_epoch": "1",
                    "mode": "development",
                    "development_epoch": "5",
                    "journal_high_seq": "18446744073709551615",
                    "loaded_core": core,
                })
            );
        }
        // DENY: a card the session did not pin
        let (st, body) = read(other.node.to_text()).await.unwrap();
        assert_eq!((st, detail_code(&body)), (404, String::new()), "{body}");
        s.still_up().await;
    });
}

/// S2.11 WP-D1-11, `GET D/cards/{node_id}/processes`. ALLOW: the owner's active session, for the card it pinned: the
/// console sends `dev.processes.list` (group `dev`, no operation key, key 14 at the pinned epoch) and renders each
/// entry in the card's order, the release as `sha256:<hex>` and the uptime as a decimal string (exact at `u64::MAX`),
/// both `null` without a session. DENY: a card answer that does not decode (entries out of order) is a 500, never
/// relayed; a card the session did not pin is the concealed 404, nothing sent.
#[test]
#[allow(clippy::too_many_lines)]
fn dev_processes_reach_the_pinned_card_and_render_releases_and_uptimes() {
    use nv_stx_console_proto::envelope::{DEV_PROCESSES_LIST_OP, DevProcess, DevProcesses};
    use nv_stx_dcbor::DValue;
    use nv_stx_types::ArtifactDigest;
    rt().block_on(async {
        let b = bed("chan-dev-processes").await;
        b.console.channels.set_heartbeat_ms(20_000);
        let g = 3;
        let card = Card::new(&b.console, 0x52, g);
        let other = Card::new(&b.console, 0x53, g);
        delegate_dev(&b.console, &card.node);
        let node = card.node.to_text();
        let ds = dev_session(&b, &card.node).await;
        let mut s = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, true, ModeCode::Development, 5),
        )
        .await;
        let (st, body) = start_session(&b, &ds).await;
        assert_eq!(st, 200, "{body}");
        let read = |n: String| {
            let (http, addr, token, ds) = (b.http.clone(), b.addr, b.token.clone(), ds.clone());
            tokio::spawn(async move {
                ask(
                    &http,
                    addr,
                    format!(
                        "GET /dev/v1/sessions/{ds}/cards/{n}/processes HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\r\n"
                    ),
                )
                .await
                .unwrap()
            })
        };
        let inline = |req: &ChannelRequest, body: Vec<u8>| ChannelResponse {
            request_id: req.request_id,
            http_status: 200,
            error: None,
            headers: Vec::new(),
            operation_id: None,
            body: BodyDescriptor::Inline(body),
            critical_keys: Vec::new(),
        };
        let answer = DevProcesses {
            processes: vec![
                DevProcess {
                    instance: "cp-005".to_owned(),
                    state: "not_installed".to_owned(),
                    running_release: None,
                    up_for_s: None,
                },
                DevProcess {
                    instance: "cp-023".to_owned(),
                    state: "running".to_owned(),
                    running_release: Some(ArtifactDigest([0xab; 32])),
                    up_for_s: Some(u64::MAX),
                },
            ],
            critical_keys: Vec::new(),
        };
        let p = read(node.clone());
        let (stream, req) = s.dev_request_of(DEV_PROCESSES_LIST_OP).await;
        let d = req.dev.clone().expect("key 14");
        assert_eq!(
            (
                req.action_group,
                req.operation_key.is_none(),
                d.node_id,
                d.development_epoch.get()
            ),
            (ActionGroup::Dev, true, card.node, 5)
        );
        s.respond(stream, &inline(&req, answer.encode().unwrap()));
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({
                "processes": [
                    {"instance": "cp-005", "state": "not_installed", "running_release": null, "up_for_s": null},
                    {
                        "instance": "cp-023",
                        "state": "running",
                        "running_release": format!("sha256:{}", "ab".repeat(32)),
                        "up_for_s": "18446744073709551615",
                    },
                ]
            })
        );
        // DENY: entries out of order do not decode, so nothing of the card's answer is relayed
        let entry = |i: &str| {
            DValue::Map(vec![
                (DValue::Uint(1), DValue::Text(i.to_owned())),
                (DValue::Uint(2), DValue::Text("not_installed".to_owned())),
                (DValue::Uint(3), DValue::Null),
                (DValue::Uint(4), DValue::Null),
            ])
        };
        let unordered = nv_stx_dcbor::encode(&DValue::Map(vec![(
            DValue::Uint(1),
            DValue::Array(vec![entry("cp-023"), entry("cp-005")]),
        )]))
        .unwrap();
        let p = read(node.clone());
        let (stream, req) = s.dev_request_of(DEV_PROCESSES_LIST_OP).await;
        s.respond(stream, &inline(&req, unordered));
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 500, "{body}");
        assert!(!body.contains("cp-023"), "{body}");
        // DENY: a card the session did not pin
        let (st, body) = read(other.node.to_text()).await.unwrap();
        assert_eq!((st, detail_code(&body)), (404, String::new()), "{body}");
        s.still_up().await;
    });
}

/// The card's 200 RESPONSE to `req` carrying `body` inline.
fn inline_ok(req: &ChannelRequest, body: Vec<u8>) -> ChannelResponse {
    ChannelResponse {
        request_id: req.request_id,
        http_status: 200,
        error: None,
        headers: Vec::new(),
        operation_id: None,
        body: BodyDescriptor::Inline(body),
        critical_keys: Vec::new(),
    }
}

/// S2.11 slice 2, `GET D/cards/{node_id}/dumps`. ALLOW: the owner's active session, for the card it pinned: the console
/// sends `dev.dumps.list` (group `dev`, no operation key, key 14 at the pinned epoch, the read TTL) and renders each
/// entry in the card's order, the IDs in their text forms and every u64 a decimal string (exact at `u64::MAX`), with
/// `omitted`. DENY: a card answer that does not decode (entries out of order) is a 500, never relayed; a card the
/// session did not pin is the concealed 404, nothing sent.
#[test]
#[allow(clippy::too_many_lines)]
fn dev_dumps_list_reaches_the_pinned_card_and_renders_ids_and_u64s() {
    use nv_stx_console_proto::envelope::{CaptureKind, DEV_DUMPS_LIST_OP, DevDump, DevDumps};
    use nv_stx_dcbor::DValue;
    use nv_stx_types::id::{CaptureId, InstallationId};
    rt().block_on(async {
        let b = bed("chan-dev-dumps").await;
        b.console.channels.set_heartbeat_ms(20_000);
        let g = 3;
        let card = Card::new(&b.console, 0x54, g);
        let other = Card::new(&b.console, 0x55, g);
        delegate_dev(&b.console, &card.node);
        let node = card.node.to_text();
        let ds = dev_session(&b, &card.node).await;
        let mut s = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, true, ModeCode::Development, 5),
        )
        .await;
        let (st, body) = start_session(&b, &ds).await;
        assert_eq!(st, 200, "{body}");
        let read = |n: String| {
            let (http, addr, token, ds) = (b.http.clone(), b.addr, b.token.clone(), ds.clone());
            tokio::spawn(async move {
                ask(
                    &http,
                    addr,
                    format!(
                        "GET /dev/v1/sessions/{ds}/cards/{n}/dumps HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\r\n"
                    ),
                )
                .await
                .unwrap()
            })
        };
        let (cp1, cp2) = (
            CaptureId::from_bytes([0x0c; 16]).unwrap(),
            CaptureId::from_bytes([0x0d; 16]).unwrap(),
        );
        let inst = InstallationId::from_bytes([0x1a; 16]).unwrap();
        let answer = DevDumps {
            dumps: vec![
                DevDump {
                    capture_id: cp1,
                    installation_id: inst,
                    instance: "cp-023".to_owned(),
                    size: 4096,
                    truncated_bytes: 0,
                    unreadable_segments: 2,
                    development_epoch: NonZeroU64::new(5).unwrap(),
                    kind: CaptureKind::Core,
                },
                DevDump {
                    capture_id: cp2,
                    installation_id: inst,
                    instance: "cp-023".to_owned(),
                    size: u64::MAX,
                    truncated_bytes: u64::MAX,
                    unreadable_segments: u64::MAX,
                    development_epoch: NonZeroU64::new(u64::MAX).unwrap(),
                    kind: CaptureKind::Profile,
                },
            ],
            omitted: 7,
            critical_keys: Vec::new(),
        };
        let p = read(node.clone());
        let (stream, req) = s.dev_request_of(DEV_DUMPS_LIST_OP).await;
        let d = req.dev.clone().expect("key 14");
        assert_eq!(
            (
                req.action_group,
                req.operation_key.is_none(),
                req.ttl_ms,
                d.node_id,
                d.development_epoch.get()
            ),
            (ActionGroup::Dev, true, 5_000, card.node, 5)
        );
        s.respond(stream, &inline_ok(&req, answer.encode().unwrap()));
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 200, "{body}");
        let max = "18446744073709551615";
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({
                "dumps": [
                    {
                        "capture_id": cp1.to_text(),
                        "installation_id": inst.to_text(),
                        "instance": "cp-023",
                        "size": "4096",
                        "truncated_bytes": "0",
                        "unreadable_segments": "2",
                        "development_epoch": "5",
                        "kind": "core",
                    },
                    {
                        "capture_id": cp2.to_text(),
                        "installation_id": inst.to_text(),
                        "instance": "cp-023",
                        "size": max,
                        "truncated_bytes": max,
                        "unreadable_segments": max,
                        "development_epoch": max,
                        "kind": "profile",
                    },
                ],
                "omitted": "7",
            })
        );
        assert!(cp1.to_text().starts_with("cp_") && inst.to_text().starts_with("in_"));
        // DENY: entries out of order do not decode, so nothing of the card's answer is relayed
        let entry = |id: u8| {
            DValue::Map(vec![
                (DValue::Uint(1), DValue::Bytes(vec![id; 16])),
                (DValue::Uint(2), DValue::Bytes(vec![0x1a; 16])),
                (DValue::Uint(3), DValue::Text("cp-077".to_owned())),
                (DValue::Uint(4), DValue::Uint(1)),
                (DValue::Uint(5), DValue::Uint(0)),
                (DValue::Uint(6), DValue::Uint(0)),
                (DValue::Uint(7), DValue::Uint(5)),
            ])
        };
        let unordered = nv_stx_dcbor::encode(&DValue::Map(vec![
            (
                DValue::Uint(1),
                DValue::Array(vec![entry(0x0d), entry(0x0c)]),
            ),
            (DValue::Uint(2), DValue::Uint(0)),
        ]))
        .unwrap();
        let p = read(node.clone());
        let (stream, req) = s.dev_request_of(DEV_DUMPS_LIST_OP).await;
        s.respond(stream, &inline_ok(&req, unordered));
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 500, "{body}");
        assert!(!body.contains("cp-077"), "{body}");
        // DENY: a card the session did not pin
        let (st, body) = read(other.node.to_text()).await.unwrap();
        assert_eq!((st, detail_code(&body)), (404, String::new()), "{body}");
        s.still_up().await;
    });
}

/// S2.11 slice 2, `POST D/cards/{node_id}/dumps`. ALLOW: the owner's active session, for the card it pinned: the console
/// sends `dev.dumps.capture` (group `dev`, key 14 at the pinned epoch, a `con-dev-dump-{ds}-…` operation key that is
/// fresh per request, TTL 300 s in keys 12 and 14.7, the body `{1: installation_id}`) and renders the card's answer as
/// `{capture_id, size, sha256, truncated_bytes}` (the ID's text form, the digest as 64 lowercase hex digits, the u64s as
/// decimal strings); no C1 record is written. The card's refusal passes through with its code. DENY, each with nothing
/// sent to the card: a malformed body (`ERR_MALFORMED_MESSAGE`: not an object, an unknown member, no ID, an ID that
/// does not parse or of another kind); another administrator's session and a card the session did not pin (the
/// concealed 404).
#[test]
#[allow(clippy::too_many_lines)]
fn dev_dumps_capture_relays_to_the_pinned_card_and_renders_its_answer() {
    use crate::store::{DevSession, Rec};
    use nv_stx_console_proto::envelope::{DEV_DUMPS_CAPTURE_OP, DevDumpCapture, DevDumpCaptured};
    use nv_stx_types::id::{CaptureId, DevSessionId, InstallationId, PrincipalId};
    rt().block_on(async {
        let b = bed("chan-dev-dump-capture").await;
        b.console.channels.set_heartbeat_ms(20_000);
        let g = 3;
        let card = Card::new(&b.console, 0x56, g);
        let other = Card::new(&b.console, 0x57, g);
        delegate_dev(&b.console, &card.node);
        let node = card.node.to_text();
        let ds = dev_session(&b, &card.node).await;
        let mut s = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, true, ModeCode::Development, 5),
        )
        .await;
        let (st, body) = start_session(&b, &ds).await;
        assert_eq!(st, 200, "{body}");
        let inst = InstallationId::from_bytes([0x1a; 16]).unwrap();
        let good = serde_json::json!({"installation_id": inst.to_text()}).to_string();
        let capture = |d: &str, n: &str, body: &str| {
            let (http, addr, token) = (b.http.clone(), b.addr, b.token.clone());
            let req = admin_req(
                "POST",
                &format!("/dev/v1/sessions/{d}/cards/{n}/dumps"),
                &token,
                body,
            );
            tokio::spawn(async move { ask(&http, addr, req).await.unwrap() })
        };
        let c1_before = b
            .console
            .store()
            .read(crate::store::tests::c1_view)
            .unwrap()
            .len();

        // ALLOW
        let cp = CaptureId::from_bytes([0x0c; 16]).unwrap();
        let mut keys = Vec::new();
        for (size, sha, truncated) in [(4096_u64, 0xe3_u8, 0_u64), (u64::MAX, 0x0f, u64::MAX)] {
            let p = capture(&ds, &node, &good);
            let (stream, req) = s.dev_request_of(DEV_DUMPS_CAPTURE_OP).await;
            let d = req.dev.clone().expect("key 14");
            assert_eq!(
                (
                    req.action_group,
                    req.ttl_ms,
                    d.node_id,
                    d.dev_session_id.to_text(),
                    d.development_epoch.get(),
                    d.ttl_ms,
                ),
                // the XO's 8.5 s capture TTL (the card waits on its helper at most that long)
                (ActionGroup::Dev, 8_500, card.node, ds.clone(), 5, 8_500)
            );
            let key = req.operation_key.clone().expect("a mutation carries key 9");
            let token = key
                .strip_prefix(&format!("con-dev-dump-{ds}-"))
                .expect("the dump key form");
            assert!(
                token.len() == 32 && token.bytes().all(|c| c.is_ascii_hexdigit()),
                "{key}"
            );
            keys.push(key);
            let BodyDescriptor::Inline(sent) = &req.body else {
                panic!("inline body")
            };
            assert_eq!(
                DevDumpCapture::decode(sent).unwrap(),
                DevDumpCapture {
                    installation_id: inst,
                    critical_keys: Vec::new(),
                }
            );
            let answer = DevDumpCaptured {
                capture_id: cp,
                size,
                sha256: [sha; 32],
                truncated_bytes: truncated,
                critical_keys: Vec::new(),
            };
            s.respond(stream, &inline_ok(&req, answer.encode().unwrap()));
            let (st, body) = p.await.unwrap();
            assert_eq!(st, 200, "{body}");
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["capture_id"], cp.to_text(), "{body}");
            assert!(cp.to_text().starts_with("cp_"));
            assert_eq!(v["size"], size.to_string(), "{body}");
            assert_eq!(v["sha256"], format!("{sha:02x}").repeat(32), "{body}");
            assert_eq!(v["truncated_bytes"], truncated.to_string(), "{body}");
            assert_eq!(v.as_object().unwrap().len(), 4, "no other member: {body}");
        }
        assert_ne!(keys[0], keys[1], "each capture is a new operation");
        // the console stores no record of a capture
        assert_eq!(
            b.console
                .store()
                .read(crate::store::tests::c1_view)
                .unwrap()
                .len(),
            c1_before
        );

        // the card's refusal passes through with its code
        let p = capture(&ds, &node, &good);
        let (stream, req) = s.dev_request_of(DEV_DUMPS_CAPTURE_OP).await;
        s.refuse(stream, &req, 409, con::CON_MODE_EPOCH_STALE);
        let (st, body) = p.await.unwrap();
        assert_eq!(
            (st, detail_code(&body).as_str()),
            (409, "CON_MODE_EPOCH_STALE"),
            "{body}"
        );

        // DENY: a malformed body, nothing sent
        let other_kind = serde_json::json!({"installation_id": cp.to_text()}).to_string();
        let extra = serde_json::json!({"installation_id": inst.to_text(), "pid": 1}).to_string();
        for bad in [
            "",
            "[]",
            "{}",
            r#"{"installation_id": "in_x"}"#,
            r#"{"installation_id": 7}"#,
            other_kind.as_str(),
            extra.as_str(),
        ] {
            let (st, body) = capture(&ds, &node, bad).await.unwrap();
            assert_eq!(
                (st, detail_code(&body).as_str()),
                (400, "ERR_MALFORMED_MESSAGE"),
                "{bad}: {body}"
            );
        }
        s.still_up().await;

        // DENY: another administrator's session over the same card, a card the session did not pin; nothing sent
        let theirs = DevSessionId::from_bytes([0x5d; 16]).unwrap().to_text();
        let x = b
            .console
            .store()
            .read(|e| e.session(&ds).cloned())
            .unwrap()
            .unwrap();
        b.console
            .store()
            .transact(|_| {
                Ok::<_, ()>((
                    vec![Rec::Session(DevSession {
                        id: theirs.clone(),
                        created_by: PrincipalId::from_bytes([0x5a; 16]).unwrap().to_text(),
                        ..x
                    })],
                    (),
                ))
            })
            .unwrap();
        for (d, n) in [
            (theirs.as_str(), node.as_str()),
            (ds.as_str(), other.node.to_text().as_str()),
        ] {
            let (st, body) = capture(d, n, &good).await.unwrap();
            assert_eq!((st, detail_code(&body)), (404, String::new()), "{d} {n}");
        }
        s.still_up().await;
    });
}

/// Test-clock slice (c) of SEAM-06, `PUT` and `GET D/cards/{node_id}/test-clock` (nv-stx3's rulings (i), (iv)(b)). ALLOW:
/// the owner's active session, for the card it pinned: a PUT sends `dev.test_clock.set` (group `dev`, key 14 at the
/// pinned epoch, a fresh `con-dev-tclk-{ds}-…` operation key, TTL 5 s, the body's numbers from their decimal text) and
/// renders the card's answer back in the same JSON form; a GET sends `dev.test_clock.get` with no operation key. The
/// card's refusals pass through with their codes (its mode out of the epoch, no script). DENY, each with nothing sent to
/// the card: a body out of its form (`MGT_FIELD_INVALID`); no session (401); another administrator's session and a
/// card the session did not pin (the concealed 404, as every dev route answers).
#[test]
#[allow(clippy::too_many_lines)]
fn dev_test_clock_relays_to_the_pinned_card_and_renders_its_answer() {
    use crate::store::{DevSession, Rec};
    use nv_stx_console_proto::envelope::{
        DEV_TEST_CLOCK_GET_OP, DEV_TEST_CLOCK_SET_OP, DevTestClock, DevTestClockStep,
    };
    use nv_stx_types::id::{DevSessionId, PrincipalId};
    rt().block_on(async {
        let b = bed("chan-dev-test-clock").await;
        b.console.channels.set_heartbeat_ms(20_000);
        let g = 3;
        let card = Card::new(&b.console, 0x58, g);
        let other = Card::new(&b.console, 0x59, g);
        delegate_dev(&b.console, &card.node);
        let node = card.node.to_text();
        let ds = dev_session(&b, &card.node).await;
        let mut s = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, true, ModeCode::Development, 5),
        )
        .await;
        let (st, body) = start_session(&b, &ds).await;
        assert_eq!(st, 200, "{body}");
        let call = |m: &str, d: &str, n: &str, body: &str, token: Option<&str>| {
            let (http, addr) = (b.http.clone(), b.addr);
            let token = token.map_or_else(|| b.token.clone(), str::to_owned);
            let req = admin_req(
                m,
                &format!("/dev/v1/sessions/{d}/cards/{n}/test-clock"),
                &token,
                body,
            );
            tokio::spawn(async move { ask(&http, addr, req).await.unwrap() })
        };
        let good = serde_json::json!({
            "offset_ms": "-9223372036854775808",
            "uncertainty_ms": 250,
            "steps": [
                {"at_ms": "1000", "jump_ms": "-2000"},
                {"at_ms": "18446744073709551615", "jump_ms": "9223372036854775807"},
            ],
        });
        let wire = DevTestClock {
            offset_ms: i64::MIN,
            uncertainty_ms: 250,
            steps: vec![
                DevTestClockStep {
                    at_ms: 1_000,
                    jump_ms: -2_000,
                },
                DevTestClockStep {
                    at_ms: u64::MAX,
                    jump_ms: i64::MAX,
                },
            ],
            critical_keys: Vec::new(),
        };
        let c1_before = b
            .console
            .store()
            .read(crate::store::tests::c1_view)
            .unwrap()
            .len();

        // ALLOW: the set
        let mut keys = Vec::new();
        for _ in 0..2 {
            let p = call("PUT", &ds, &node, &good.to_string(), None);
            let (stream, req) = s.dev_request_of(DEV_TEST_CLOCK_SET_OP).await;
            let d = req.dev.clone().expect("key 14");
            assert_eq!(
                (
                    req.action_group,
                    req.ttl_ms,
                    d.node_id,
                    d.dev_session_id.to_text(),
                    d.development_epoch.get(),
                    d.ttl_ms,
                ),
                (ActionGroup::Dev, 5_000, card.node, ds.clone(), 5, 5_000)
            );
            let key = req.operation_key.clone().expect("a mutation carries key 9");
            let token = key
                .strip_prefix(&format!("con-dev-tclk-{ds}-"))
                .expect("the test-clock key form");
            assert!(
                token.len() == 32 && token.bytes().all(|c| c.is_ascii_hexdigit()),
                "{key}"
            );
            keys.push(key);
            let BodyDescriptor::Inline(sent) = &req.body else {
                panic!("inline body")
            };
            assert_eq!(DevTestClock::decode(sent).unwrap(), wire);
            s.respond(stream, &inline_ok(&req, wire.encode().unwrap()));
            let (st, body) = p.await.unwrap();
            assert_eq!(st, 200, "{body}");
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&body).unwrap(),
                good,
                "{body}"
            );
        }
        assert_ne!(keys[0], keys[1], "each set is a new operation");
        // ALLOW: the read, a read with no operation key
        let p = call("GET", &ds, &node, "", None);
        let (stream, req) = s.dev_request_of(DEV_TEST_CLOCK_GET_OP).await;
        assert_eq!(req.operation_key, None);
        assert_eq!(req.dev.as_ref().unwrap().development_epoch.get(), 5);
        s.respond(stream, &inline_ok(&req, wire.encode().unwrap()));
        let (st, body) = p.await.unwrap();
        assert_eq!(
            (st, serde_json::from_str::<serde_json::Value>(&body).unwrap()),
            (200, good.clone()),
            "{body}"
        );
        // the console stores no record of a script
        assert_eq!(
            b.console
                .store()
                .read(crate::store::tests::c1_view)
                .unwrap()
                .len(),
            c1_before
        );

        // the card's refusals pass through: no script held; the card out of its development epoch
        let p = call("GET", &ds, &node, "", None);
        let (stream, req) = s.dev_request_of(DEV_TEST_CLOCK_GET_OP).await;
        s.refuse(stream, &req, 404, err::ERR_CONCEALED_NOT_FOUND);
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 404, "{body}");
        let p = call("PUT", &ds, &node, &good.to_string(), None);
        let (stream, req) = s.dev_request_of(DEV_TEST_CLOCK_SET_OP).await;
        s.refuse(stream, &req, 409, con::CON_MODE_EPOCH_STALE);
        let (st, body) = p.await.unwrap();
        assert_eq!(
            (st, detail_code(&body).as_str()),
            (409, "CON_MODE_EPOCH_STALE"),
            "{body}"
        );

        // DENY: a body out of its form, nothing sent
        for bad in [
            "",
            "[]",
            "{}",
            r#"{"offset_ms": 0, "uncertainty_ms": 0, "steps": []}"#,
            r#"{"offset_ms": "-0", "uncertainty_ms": 0, "steps": []}"#,
            r#"{"offset_ms": "+1", "uncertainty_ms": 0, "steps": []}"#,
            r#"{"offset_ms": "01", "uncertainty_ms": 0, "steps": []}"#,
            r#"{"offset_ms": "9223372036854775808", "uncertainty_ms": 0, "steps": []}"#,
            r#"{"offset_ms": "0", "uncertainty_ms": "0", "steps": []}"#,
            r#"{"offset_ms": "0", "uncertainty_ms": -1, "steps": []}"#,
            r#"{"offset_ms": "0", "uncertainty_ms": 4294967296, "steps": []}"#,
            r#"{"offset_ms": "0", "uncertainty_ms": 0}"#,
            r#"{"offset_ms": "0", "uncertainty_ms": 0, "steps": [], "x": 1}"#,
            r#"{"offset_ms": "0", "uncertainty_ms": 0, "steps": [{"at_ms": "-1", "jump_ms": "1"}]}"#,
            r#"{"offset_ms": "0", "uncertainty_ms": 0, "steps": [{"at_ms": "18446744073709551616", "jump_ms": "1"}]}"#,
            r#"{"offset_ms": "0", "uncertainty_ms": 0, "steps": [{"at_ms": "1"}]}"#,
            r#"{"offset_ms": "0", "uncertainty_ms": 0, "steps": [{"at_ms": 1, "jump_ms": "1"}]}"#,
        ] {
            let (st, body) = call("PUT", &ds, &node, bad, None).await.unwrap();
            assert_eq!(
                (st, detail_code(&body).as_str()),
                (422, "MGT_FIELD_INVALID"),
                "{bad}: {body}"
            );
        }
        s.still_up().await;

        // DENY: no session
        for m in ["PUT", "GET"] {
            let (st, body) = call(m, &ds, &node, &good.to_string(), Some("nvx1s_not_a_session"))
                .await
                .unwrap();
            assert_eq!(st, 401, "{m}: {body}");
        }
        // DENY: another administrator's session over the same card, a card the session did not pin; nothing sent
        let theirs = DevSessionId::from_bytes([0x5e; 16]).unwrap().to_text();
        let x = b
            .console
            .store()
            .read(|e| e.session(&ds).cloned())
            .unwrap()
            .unwrap();
        b.console
            .store()
            .transact(|_| {
                Ok::<_, ()>((
                    vec![Rec::Session(DevSession {
                        id: theirs.clone(),
                        created_by: PrincipalId::from_bytes([0x5a; 16]).unwrap().to_text(),
                        ..x
                    })],
                    (),
                ))
            })
            .unwrap();
        for m in ["PUT", "GET"] {
            for (d, n) in [
                (theirs.as_str(), node.as_str()),
                (ds.as_str(), other.node.to_text().as_str()),
            ] {
                let (st, body) = call(m, d, n, &good.to_string(), None).await.unwrap();
                assert_eq!((st, detail_code(&body)), (404, String::new()), "{m} {d} {n}");
            }
        }
        s.still_up().await;
    });
}

/// `schemas/records/mgmt/repro-bundle.v1.schema.json`, read as the independent oracle of the document's shape.
const REPRO_BUNDLE_SCHEMA: &str =
    include_str!("../../../../schemas/records/mgmt/repro-bundle.v1.schema.json");

/// RFC 8785 JCS written here, independently of `nv_stx_mgmt_api::jcs`, for the subset a bundle document uses: members
/// sorted by their names' UTF-16 code units, no whitespace, strings in serde_json's escaping (RFC 8785 §3.2.2.2's:
/// the short escapes, `\u00xx` lowercase for the other controls, nothing else escaped), and only integers below 2^53
/// (whose ECMAScript form is their decimal text). Any other number fails the test.
pub(super) fn jcs_oracle(v: &serde_json::Value, out: &mut String) {
    use serde_json::Value;
    match v {
        Value::Object(m) => {
            let mut names: Vec<&String> = m.keys().collect();
            names.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in names.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap());
                out.push(':');
                jcs_oracle(&m[k], out);
            }
            out.push('}');
        }
        Value::Array(xs) => {
            out.push('[');
            for (i, x) in xs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs_oracle(x, out);
            }
            out.push(']');
        }
        Value::Number(n) => {
            assert!(
                n.as_u64().is_some_and(|x| x < 1 << 53),
                "a bundle document number is a small unsigned integer: {n}"
            );
            out.push_str(&n.to_string());
        }
        x => out.push_str(&serde_json::to_string(x).unwrap()),
    }
}

/// The member names of a JSON object.
fn member_names(v: &serde_json::Value) -> std::collections::BTreeSet<String> {
    v.as_object().unwrap().keys().cloned().collect()
}

/// A `required` list of the repro-bundle schema (`ptr` a JSON pointer into it) as a set.
fn schema_required(ptr: &str) -> std::collections::BTreeSet<String> {
    let s: serde_json::Value = serde_json::from_str(REPRO_BUNDLE_SCHEMA).unwrap();
    s.pointer(ptr)
        .and_then(serde_json::Value::as_array)
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_owned())
        .collect()
}

/// A card's `dev.bundles.capture` answer at development epoch `epoch`: a BF3's facts without DOCA, one hosted
/// instance at generation `u64::MAX` and one armed fault (the session's D/faults seq 1).
fn bundle_contribution(epoch: u64) -> nv_stx_console_proto::envelope::DevBundleContribution {
    use nv_stx_console_proto::envelope::{
        DevBundleContribution, DevBundleFault, DevBundleInstalled, DevBundlePlatform,
    };
    DevBundleContribution {
        development_epoch: NonZeroU64::new(epoch).unwrap(),
        loaded_core: Some(ArtifactDigest([0xc0; 32])),
        core_generation: 7,
        platform: DevBundlePlatform {
            card_slug: Some("bf3-b3220".to_owned()),
            part_number: Some("900-9D3B6-00CV-AA0".to_owned()),
            psid: Some("MT_0000000884".to_owned()),
            firmware: Some("32.43.1014".to_owned()),
            bsp: Some("4.9.0".to_owned()),
            doca: None,
            kernel: "5.15.0-1060-bluefield".to_owned(),
            execution_mode: Some("dpu".to_owned()),
            bom_digest: [0xb0; 32],
        },
        installed: vec![DevBundleInstalled {
            instance: "cp-023".to_owned(),
            artifact: ArtifactDigest([0xab; 32]),
            generation: u64::MAX,
            state: "active".to_owned(),
        }],
        faults: vec![DevBundleFault {
            seq: std::num::NonZeroU32::new(1).unwrap(),
            failpoint: "mgt.journal.after_persist_before_reply".to_owned(),
            hits: 2,
        }],
        critical_keys: Vec::new(),
    }
}

/// Creates a development session over `card` permitting `ops`, as the bed's administrator; its `ds_…`.
async fn bundle_session(b: &Bed, card: &NodeId, ops: &[&str]) -> String {
    let body = serde_json::json!({
        "cards": [card.to_text()],
        "workspace": "ws-bundles",
        "permitted_operations": ops,
    })
    .to_string();
    let (st, body) = ask(
        &b.http,
        b.addr,
        admin_req("POST", "/dev/v1/sessions", &b.token, &body),
    )
    .await
    .unwrap();
    assert_eq!(st, 201, "{body}");
    serde_json::from_str::<serde_json::Value>(&body).unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// `GET path` as the bed's administrator: the status and the parsed body.
async fn admin_get(b: &Bed, path: &str) -> (u16, serde_json::Value) {
    let (st, body) = ask(
        &b.http,
        b.addr,
        format!(
            "GET {path} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {}\r\n\r\n",
            b.token
        ),
    )
    .await
    .unwrap();
    (st, serde_json::from_str(&body).unwrap())
}

/// S2.13 PR-4 slice 1, `POST D/bundles` in an active session. ALLOW: the console sends the bundle card
/// `dev.bundles.capture` (group `dev`, a read: no operation key, no body, key 14 at the pinned epoch 5, TTL 5 s in keys
/// 12 and 14.7), and on the card's contribution answers 201 `captured` with the document:
/// - `bundle_digest` is `sha256:` + the SHA-256 of the document's JCS text computed here independently, and the stored
///   record holds exactly that text;
/// - the document's members, a card's and its platform's are the `required` lists of
///   `schemas/records/mgmt/repro-bundle.v1.schema.json` (the hand-written oracle), and its values are the card's
///   contribution, the session's pins and the console's artifact and fault records (u64s as decimal strings, DOCA
///   `null`, no fault selector);
/// - the detail answers the same, and the list the same without the document.
///
/// CT-TEL-04 slice: the administrator's password and bearer token are in neither the document nor the journal bytes.
#[test]
#[allow(clippy::too_many_lines)]
fn dev_bundles_create_captures_the_cards_contribution_into_a_jcs_digested_document() {
    use crate::store::{DevFault, Rec};
    use nv_stx_console_proto::envelope::DEV_BUNDLES_CAPTURE_OP;
    rt().block_on(async {
        let d = scratch("chan-dev-bundle-capture");
        let b = bed_at(&d, None).await;
        b.console.channels.set_heartbeat_ms(20_000);
        let g = 3;
        let card = Card::new(&b.console, 0x58, g);
        delegate_dev(&b.console, &card.node);
        let node = card.node.to_text();
        let ds = bundle_session(&b, &card.node, &["bundles", "artifacts"]).await;
        let digest = format!("sha256:{}", "ab".repeat(32));
        let artifact = serde_json::json!({
            "artifact_digest": digest,
            "package": "nv-stx-plugin-hello",
            "source_digest": "cd".repeat(32),
            "target": "aarch64-unknown-linux-gnu",
            "abi": "nvx-abi-1",
        })
        .to_string();
        let (st, body) = ask(
            &b.http,
            b.addr,
            admin_req(
                "POST",
                &format!("/dev/v1/sessions/{ds}/artifacts"),
                &b.token,
                &artifact,
            ),
        )
        .await
        .unwrap();
        assert_eq!(st, 201, "{body}");
        // the session's D/faults record seq 1, as an armed create leaves it, with a selector the document never carries
        let fault: DevFault = serde_json::from_value(serde_json::json!({
            "session": ds,
            "seq": 1,
            "failpoint": "mgt.journal.after_persist_before_reply",
            "target": {"node_id": node, "service": "nv-stx-agent"},
            "action": {"delay": {"ms": 5}},
            "trigger": "always",
            "lifetime": {"max_hits": 3, "expires_ms": 60000},
            "cleanup": "auto",
            "selector": {
                "namespace_id": nv_stx_types::id::NamespaceId::from_bytes([0x21; 16]).unwrap().to_text(),
                "bucket_id": nv_stx_types::id::BucketId::from_bytes([0x22; 16]).unwrap().to_text(),
                "key_prefix": "canary-prefix/",
            },
            "state": "armed",
            "requested_by": "pr_x",
            "created_unix_ms": 1,
        }))
        .unwrap();
        b.console
            .store()
            .transact(|_| Ok::<_, ()>((vec![Rec::Fault(fault)], ())))
            .unwrap();
        let mut s = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, true, ModeCode::Development, 5),
        )
        .await;
        let (st, body) = start_session(&b, &ds).await;
        assert_eq!(st, 200, "{body}");

        let create = serde_json::json!({"label": "repro-1", "artifact_digests": [digest]}).to_string();
        let p = {
            let (http, addr, req) = (
                b.http.clone(),
                b.addr,
                admin_req(
                    "POST",
                    &format!("/dev/v1/sessions/{ds}/bundles"),
                    &b.token,
                    &create,
                ),
            );
            tokio::spawn(async move { ask(&http, addr, req).await.unwrap() })
        };
        let (stream, req) = s.dev_request_of(DEV_BUNDLES_CAPTURE_OP).await;
        let dv = req.dev.clone().expect("key 14");
        assert_eq!(
            (
                req.action_group,
                req.operation_key.is_none(),
                req.ttl_ms,
                dv.node_id,
                dv.dev_session_id.to_text(),
                dv.development_epoch.get(),
                dv.ttl_ms,
            ),
            (ActionGroup::Dev, true, 5_000, card.node, ds.clone(), 5, 5_000)
        );
        assert!(matches!(req.body, BodyDescriptor::Empty), "{:?}", req.body);
        s.respond(
            stream,
            &inline_ok(&req, bundle_contribution(5).encode().unwrap()),
        );
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 201, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            (
                v["state"].clone(),
                v["detail_code"].clone(),
                v["seq"].clone()
            ),
            ("captured".into(), serde_json::Value::Null, 1.into()),
            "{body}"
        );
        assert!(v["captured_at"].is_string(), "{body}");
        let doc = &v["document"];

        // the digest, against JCS computed here
        let mut text = String::new();
        jcs_oracle(doc, &mut text);
        let want = format!(
            "sha256:{}",
            crate::api::rollout::hex(
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, text.as_bytes()).as_ref()
            )
        );
        assert_eq!(v["bundle_digest"], want.as_str(), "{body}");
        let stored = b
            .console
            .store()
            .read(|e| {
                e.bundles
                    .iter()
                    .find(|x| x.session == ds && x.seq == 1)
                    .cloned()
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            (stored.document.as_deref(), stored.bundle_digest.as_deref()),
            (Some(text.as_str()), Some(want.as_str()))
        );

        // the shape, against the schema file: its required members plus S2.13's optional content and labels
        let plus = |mut set: std::collections::BTreeSet<String>, extra: &[&str]| {
            set.extend(extra.iter().map(|x| (*x).to_owned()));
            set
        };
        assert_eq!(
            member_names(doc),
            plus(
                schema_required("/required"),
                &["seeds", "signature_bypass", "dev_limitations", "restore"]
            )
        );
        let c0 = &doc["cards"][0];
        assert_eq!(
            member_names(c0),
            plus(schema_required("/$defs/card/required"), &["labels"])
        );
        assert_eq!(
            member_names(&c0["platform"]),
            schema_required("/$defs/card/properties/platform/required")
        );
        for (list, def) in [
            ("artifacts", "artifact"),
            ("config_generations", "config_generation"),
            ("faults", "fault"),
            ("development_epochs", "development_epoch"),
        ] {
            let xs = doc[list].as_array().unwrap();
            assert_eq!(xs.len(), 1, "{list}");
            assert_eq!(
                member_names(&xs[0]),
                schema_required(&format!("/$defs/{def}/required")),
                "{list}"
            );
        }

        // the values
        let max = "18446744073709551615";
        assert_eq!(
            (
                doc["schema"].clone(),
                doc["bundle_id"].clone(),
                doc["session_id"].clone(),
                doc["consistency"].clone()
            ),
            (
                "nv-stx.repro-bundle.v1".into(),
                1.into(),
                ds.as_str().into(),
                "crash_consistent".into()
            )
        );
        assert_eq!(
            c0,
            &serde_json::json!({
                "node_id": node,
                "labels": {},
                "loaded_core": format!("sha256:{}", "c0".repeat(32)),
                "core_generation": "7",
                "platform": {
                    "card_slug": "bf3-b3220",
                    "part_number": "900-9D3B6-00CV-AA0",
                    "psid": "MT_0000000884",
                    "firmware": "32.43.1014",
                    "bsp": "4.9.0",
                    "doca": null,
                    "kernel": "5.15.0-1060-bluefield",
                    "execution_mode": "dpu",
                    "bom_digest": format!("sha256:{}", "b0".repeat(32)),
                },
                "storage": null,
            })
        );
        assert_eq!(
            doc["config_generations"],
            serde_json::json!([{
                "node_id": node,
                "instance": "cp-023",
                "artifact_digest": digest,
                "generation": max,
                "state": "active",
            }])
        );
        assert_eq!(
            doc["faults"],
            serde_json::json!([{
                "node_id": node,
                "seq": 1,
                "failpoint": "mgt.journal.after_persist_before_reply",
                "hits": "2",
                "definition": {
                    "target": {"node_id": node, "service": "nv-stx-agent", "instance": null},
                    "action": {"delay": {"ms": "5"}},
                    "trigger": "always",
                    "lifetime": {"max_hits": "3", "expires_ms": "60000"},
                    "cleanup": "auto",
                },
            }])
        );
        assert_eq!(
            doc["artifacts"],
            serde_json::json!([{
                "artifact_digest": digest,
                "package": "nv-stx-plugin-hello",
                "source_digest": "cd".repeat(32),
                "symbol_digest": null,
                "target": "aarch64-unknown-linux-gnu",
                "abi": "nvx-abi-1",
                "build_seq": null,
                "signature_status": "not_required_development",
                "provenance_status": "unverified",
            }])
        );
        assert_eq!(
            doc["development_epochs"],
            serde_json::json!([{"node_id": node, "development_epoch": "5"}])
        );
        for empty in ["fixtures", "grants", "traces"] {
            assert_eq!(doc[empty], serde_json::json!([]), "{empty}");
        }
        assert_eq!((doc["workload"].clone(), doc["outcome"].clone()), (serde_json::Value::Null, serde_json::Value::Null));
        assert_eq!(
            doc["capture_classification"],
            serde_json::json!({"class": "dev-bundle-metadata", "contents": [], "may_contain_secrets": false})
        );
        assert!(!text.contains("canary-prefix") && !text.contains("pr_x"), "{text}");

        // the detail answers the same, the list without the document
        let (st, one) = admin_get(&b, &format!("/dev/v1/sessions/{ds}/bundles/1")).await;
        assert_eq!((st, &one), (200, &v));
        let (st, list) = admin_get(&b, &format!("/dev/v1/sessions/{ds}/bundles")).await;
        let mut item = v.clone();
        item.as_object_mut().unwrap().remove("document");
        assert_eq!((st, list["items"].clone()), (200, serde_json::json!([item])));

        // CT-TEL-04: no administrator secret in the document or anywhere in the journal
        let journal = std::fs::read(d.join(crate::store::JOURNAL_FILE)).unwrap();
        for canary in [PASSWORD, b.token.as_str()] {
            assert!(!text.contains(canary), "the document holds a secret");
            assert!(
                !journal.windows(canary.len()).any(|w| w == canary.as_bytes()),
                "the journal holds a secret"
            );
        }
        s.still_up().await;
    });
}

/// S2.13 EX-D1-10, EX-D1-14 and EX-D1-15, in an active session over one card:
/// - the captured document carries the card's console device labels, the armed probability fault's trigger seed, the
///   create's `workload` (order and seed, the seed a decimal string) and `fixtures` as given, `signature_bypass`
///   (`not_required_development`/`unverified`), `dev_limitations` (the SEAM-01 §3.20 words, `single-card` for one card)
///   and `restore: "unsupported_feature"`; `grants`, `traces` stay `[]` and the card's `storage` `null`; every new
///   member stays inside its schema bound;
/// - `POST …/bundles/1/export` answers 200 with exactly the stored JCS bytes: their SHA-256 is the bundle's
///   `bundle_digest`, the JCS computed here independently from the create's document is the same text, and the export
///   writes nothing (the journal is byte-identical before and after).
#[test]
#[allow(clippy::too_many_lines)]
fn dev_bundles_capture_carries_the_ex_d1_10_content_and_exports_the_digested_jcs_bytes() {
    use crate::store::{DevFault, Rec};
    use nv_stx_console_proto::envelope::DEV_BUNDLES_CAPTURE_OP;
    rt().block_on(async {
        let d = scratch("chan-dev-bundle-content");
        let b = bed_at(&d, None).await;
        b.console.channels.set_heartbeat_ms(20_000);
        let g = 3;
        let card = Card::new(&b.console, 0x59, g);
        delegate_dev(&b.console, &card.node);
        let node = card.node.to_text();
        // the card's console device labels, as a registry PATCH leaves them
        b.console
            .store()
            .transact(|e| {
                let mut dev = e.device(&node).unwrap().clone();
                dev.labels = [("rack", "r1"), ("site", "fsp01")]
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect();
                Ok::<_, ()>((vec![Rec::Device(dev)], ()))
            })
            .unwrap();
        let ds = bundle_session(&b, &card.node, &["bundles"]).await;
        // D/faults seq 1 with a seeded trigger, armed (the card reports seq 1 armed in its contribution)
        let fault: DevFault = serde_json::from_value(serde_json::json!({
            "session": ds,
            "seq": 1,
            "failpoint": "mgt.journal.after_persist_before_reply",
            "target": {"node_id": node, "service": "nv-stx-agent"},
            "action": "crash",
            "trigger": {"probability": {"p": "0.25", "seed": "18446744073709551615"}},
            "lifetime": {"max_hits": 1, "expires_ms": 60000},
            "cleanup": "auto",
            "state": "armed",
            "requested_by": "pr_x",
            "created_unix_ms": 1,
        }))
        .unwrap();
        b.console
            .store()
            .transact(|_| Ok::<_, ()>((vec![Rec::Fault(fault)], ())))
            .unwrap();
        let mut s = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, true, ModeCode::Development, 4),
        )
        .await;
        let (st, body) = start_session(&b, &ds).await;
        assert_eq!(st, 200, "{body}");

        let fixture = format!("sha256:{}", "f1".repeat(32));
        let create = serde_json::json!({
            "label": "repro-2",
            "workload": {"order": ["ct-io/put-crash-w4", "ct-io/reconcile"], "seed": "9007199254740993"},
            "fixtures": [{"name": "objects-1k", "digest": fixture}],
        })
        .to_string();
        let p = {
            let (http, addr, req) = (
                b.http.clone(),
                b.addr,
                admin_req(
                    "POST",
                    &format!("/dev/v1/sessions/{ds}/bundles"),
                    &b.token,
                    &create,
                ),
            );
            tokio::spawn(async move { ask(&http, addr, req).await.unwrap() })
        };
        let (stream, req) = s.dev_request_of(DEV_BUNDLES_CAPTURE_OP).await;
        s.respond(
            stream,
            &inline_ok(&req, bundle_contribution(4).encode().unwrap()),
        );
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 201, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["state"], "captured", "{body}");
        let doc = &v["document"];

        // the content
        assert_eq!(
            doc["cards"][0]["labels"],
            serde_json::json!({"rack": "r1", "site": "fsp01"})
        );
        assert_eq!(doc["cards"][0]["storage"], serde_json::Value::Null);
        assert_eq!(
            doc["seeds"],
            serde_json::json!([{"node_id": node, "fault_seq": 1, "seed": "18446744073709551615"}])
        );
        assert_eq!(
            doc["workload"],
            serde_json::json!({"order": ["ct-io/put-crash-w4", "ct-io/reconcile"], "seed": "9007199254740993"})
        );
        assert_eq!(
            doc["fixtures"],
            serde_json::json!([{"name": "objects-1k", "digest": fixture}])
        );
        assert_eq!(
            doc["signature_bypass"],
            serde_json::json!({"signature_status": "not_required_development", "provenance_status": "unverified"})
        );
        assert_eq!(
            doc["dev_limitations"],
            serde_json::json!(["development-mode", "unsigned-development", "crash-consistency-only", "single-card"])
        );
        assert_eq!(doc["restore"], "unsupported_feature");
        assert_eq!(
            doc["development_epochs"],
            serde_json::json!([{"node_id": node, "development_epoch": "4"}])
        );
        for empty in ["grants", "traces"] {
            assert_eq!(doc[empty], serde_json::json!([]), "{empty}");
        }
        // each new member inside its schema bound, read from the schema file
        let schema: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../schemas/records/mgmt/repro-bundle.v1.schema.json"
        ))
        .unwrap();
        let words: Vec<&str> = schema["properties"]["dev_limitations"]["items"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap())
            .collect();
        assert!(
            doc["dev_limitations"]
                .as_array()
                .unwrap()
                .iter()
                .all(|w| words.contains(&w.as_str().unwrap()))
        );
        assert_eq!(
            schema["properties"]["restore"]["enum"],
            serde_json::json!(["unsupported_feature"])
        );
        let bound = |v: &serde_json::Value| usize::try_from(v.as_u64().unwrap()).unwrap();
        assert!(
            doc["workload"]["order"].as_array().unwrap().len()
                <= bound(&schema["properties"]["workload"]["oneOf"][0]["properties"]["order"]["maxItems"])
        );
        assert!(
            doc["fixtures"].as_array().unwrap().len()
                <= bound(&schema["properties"]["fixtures"]["maxItems"])
        );

        // the export: the stored JCS bytes, digest = bundle_digest, nothing written
        let journal = || std::fs::read(d.join(crate::store::JOURNAL_FILE)).unwrap();
        let before = journal();
        let (st, exported) = ask(
            &b.http,
            b.addr,
            admin_req(
                "POST",
                &format!("/dev/v1/sessions/{ds}/bundles/1/export"),
                &b.token,
                "",
            ),
        )
        .await
        .unwrap();
        assert_eq!(st, 200, "{exported}");
        let digest = format!(
            "sha256:{}",
            crate::api::rollout::hex(
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, exported.as_bytes()).as_ref()
            )
        );
        assert_eq!(v["bundle_digest"], digest.as_str());
        let mut text = String::new();
        jcs_oracle(doc, &mut text);
        assert_eq!(exported, text);
        assert_eq!(journal(), before, "the export wrote nothing");
        // an empty JSON object is the same request
        let (st, again) = ask(
            &b.http,
            b.addr,
            admin_req(
                "POST",
                &format!("/dev/v1/sessions/{ds}/bundles/1/export"),
                &b.token,
                "{}",
            ),
        )
        .await
        .unwrap();
        assert_eq!((st, again), (200, exported));
        s.still_up().await;
    });
}

/// One active session over one card, a create answered with `contribution`: the create's status and body, the scratch
/// dir (its journal) and the session id; the bed and the card session stay up for the caller.
async fn bundle_capture_with(
    name: &str,
    contribution: nv_stx_console_proto::envelope::DevBundleContribution,
) -> (Bed, std::path::PathBuf, String, u16, String) {
    use nv_stx_console_proto::envelope::DEV_BUNDLES_CAPTURE_OP;
    let d = scratch(name);
    let b = bed_at(&d, None).await;
    b.console.channels.set_heartbeat_ms(20_000);
    let g = 3;
    let card = Card::new(&b.console, 0x59, g);
    delegate_dev(&b.console, &card.node);
    let ds = bundle_session(&b, &card.node, &["bundles"]).await;
    let mut s = connect(
        &b,
        &card,
        g,
        &dev_hello(&card, &b, g, true, ModeCode::Development, 4),
    )
    .await;
    let (st, body) = start_session(&b, &ds).await;
    assert_eq!(st, 200, "{body}");
    let p = {
        let (http, addr, req) = (
            b.http.clone(),
            b.addr,
            admin_req(
                "POST",
                &format!("/dev/v1/sessions/{ds}/bundles"),
                &b.token,
                r#"{"label": "repro-1"}"#,
            ),
        );
        tokio::spawn(async move { ask(&http, addr, req).await.unwrap() })
    };
    let (stream, req) = s.dev_request_of(DEV_BUNDLES_CAPTURE_OP).await;
    s.respond(stream, &inline_ok(&req, contribution.encode().unwrap()));
    let (st, body) = p.await.unwrap();
    s.still_up().await;
    (b, d, ds, st, body)
}

/// The session's `con.dev_session.operation` records, in C1 order: `(action, op, seq, digest as sha256:<hex> or "")`.
fn dev_session_ops(b: &Bed, ds: &str) -> Vec<(u32, u32, Option<u64>, String)> {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let sid = nv_stx_types::id::DevSessionId::parse_text(ds)
        .unwrap()
        .as_bytes()
        .to_vec();
    b.console
        .store()
        .read(|e| {
            crate::store::tests::c1_view(e)
                .into_iter()
                .filter(|v| v.kind == "con.dev_session.operation")
                .filter_map(|v| match v.event.details.and_then(|x| x.details) {
                    Some(Details::ConDevSessionOperation(d)) if d.session_id == sid => {
                        let digest = if d.digest.is_empty() {
                            String::new()
                        } else {
                            format!("sha256:{}", crate::api::rollout::hex(&d.digest))
                        };
                        Some((v.action, d.op, d.seq, digest))
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap()
}

/// The session's `con.dev_session.operation` records' outcomes, in C1 order: `(action, "succeeded" | "failed:<code>" |
/// "other")`.
fn dev_session_outcomes(b: &Bed, ds: &str) -> Vec<(u32, String)> {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    use nv_stx_telemetry::audit::proto::audit_outcome::Outcome;
    let sid = nv_stx_types::id::DevSessionId::parse_text(ds)
        .unwrap()
        .as_bytes()
        .to_vec();
    b.console
        .store()
        .read(|e| {
            crate::store::tests::c1_view(e)
                .into_iter()
                .filter(|v| v.kind == "con.dev_session.operation")
                .filter_map(|v| {
                    let outcome = match v.event.outcome.as_ref().and_then(|o| o.outcome.as_ref()) {
                        Some(Outcome::Succeeded(_)) => "succeeded".to_owned(),
                        Some(Outcome::Failed(f)) => format!("failed:{}", f.error_code),
                        _ => "other".to_owned(),
                    };
                    match v.event.details.and_then(|x| x.details) {
                        Some(Details::ConDevSessionOperation(d)) if d.session_id == sid => {
                            Some((v.action, outcome))
                        }
                        _ => None,
                    }
                })
                .collect()
        })
        .unwrap()
}

/// S2.13 M1 (XO: MAJOR, secrets), DENY: the CT-TEL-04 canary scan runs at the settle, not only at the export. A card
/// contribution carrying a secret-shaped string (an `nvx1` token in `platform.firmware`, printable ASCII the wire
/// admits) makes the create answer the export's 422 `MGT_FIELD_INVALID` on `/document` without echoing the value; the
/// bundle is `failed` with no document, digest or capture time, the journal never holds the string, and the export
/// has nothing to serve (`ERR_FAILED_PREREQUISITE`).
#[test]
fn dev_bundles_create_refuses_a_secret_shaped_capture_with_the_export_422_and_stores_nothing() {
    rt().block_on(async {
        let canary = "nvx1CANARYc4n4ryS2d13M1";
        let mut c = bundle_contribution(4);
        c.platform.firmware = Some(canary.to_owned());
        let (b, d, ds, st, body) = bundle_capture_with("chan-dev-bundle-canary", c).await;
        assert_eq!(
            (st, detail_code(&body).as_str()),
            (422, "MGT_FIELD_INVALID"),
            "{body}"
        );
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["field_errors"][0]["pointer"], "/document", "{body}");
        assert!(!body.contains(canary), "the 422 echoes the value: {body}");

        let (st, one) = admin_get(&b, &format!("/dev/v1/sessions/{ds}/bundles/1")).await;
        assert_eq!(st, 200, "{one}");
        assert_eq!(
            (
                one["state"].clone(),
                one["detail_code"].clone(),
                one["bundle_digest"].clone(),
                one["captured_at"].clone(),
                one.get("document").is_none()
            ),
            (
                "failed".into(),
                "MGT_FIELD_INVALID".into(),
                serde_json::Value::Null,
                serde_json::Value::Null,
                true
            ),
            "{one}"
        );
        let rec = b
            .console
            .store()
            .read(|e| {
                e.bundles
                    .iter()
                    .find(|x| x.session == ds && x.seq == 1)
                    .cloned()
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            (rec.document, rec.bundle_digest, rec.captured_unix_ms),
            (None, None, None)
        );
        let journal = std::fs::read(d.join(crate::store::JOURNAL_FILE)).unwrap();
        assert!(
            !journal
                .windows(canary.len())
                .any(|w| w == canary.as_bytes()),
            "the journal holds the secret-shaped string"
        );
        let (st, exported) = ask(
            &b.http,
            b.addr,
            admin_req(
                "POST",
                &format!("/dev/v1/sessions/{ds}/bundles/1/export"),
                &b.token,
                "",
            ),
        )
        .await
        .unwrap();
        assert_eq!(
            detail_code(&exported),
            "ERR_FAILED_PREREQUISITE",
            "{st} {exported}"
        );
        // S2.13 settle audit (XO ruling (A)): the create's op 6 (68) and the settle's op 6 (145), the failure with no
        // digest, never one of the refused bytes
        assert_eq!(
            dev_session_ops(&b, &ds),
            vec![
                (68, 6, Some(1), String::new()),
                (145, 6, Some(1), String::new())
            ]
        );
        // the settle's record is outcome Failed with the settle's code, never Succeeded (XO: a false audit record)
        assert_eq!(
            dev_session_outcomes(&b, &ds),
            vec![
                (68, "succeeded".to_owned()),
                (145, "failed:MGT_FIELD_INVALID".to_owned())
            ]
        );
    });
}

/// S2.13 M1, ALLOW: a normal capture (the shared contribution, every text clean) passes the settle's scan and its one
/// stored document is served byte-identical everywhere: the create's document, the detail's document and the export's
/// bytes have one RFC 8785 JCS text, whose SHA-256 is the bundle's `bundle_digest`.
#[test]
fn dev_bundles_a_clean_capture_round_trips_byte_identical_through_create_get_and_export() {
    rt().block_on(async {
        let (b, _d, ds, st, body) =
            bundle_capture_with("chan-dev-bundle-clean", bundle_contribution(4)).await;
        assert_eq!(st, 201, "{body}");
        let created: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(created["state"], "captured", "{body}");
        let (st, one) = admin_get(&b, &format!("/dev/v1/sessions/{ds}/bundles/1")).await;
        assert_eq!(st, 200, "{one}");
        let (st, exported) = ask(
            &b.http,
            b.addr,
            admin_req(
                "POST",
                &format!("/dev/v1/sessions/{ds}/bundles/1/export"),
                &b.token,
                "",
            ),
        )
        .await
        .unwrap();
        assert_eq!(st, 200, "{exported}");
        let (mut at_create, mut at_get) = (String::new(), String::new());
        jcs_oracle(&created["document"], &mut at_create);
        jcs_oracle(&one["document"], &mut at_get);
        assert_eq!(at_create, exported);
        assert_eq!(at_get, exported);
        let digest = format!(
            "sha256:{}",
            crate::api::rollout::hex(
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, exported.as_bytes()).as_ref()
            )
        );
        assert_eq!(created["bundle_digest"], digest.as_str());
        assert_eq!(one["bundle_digest"], digest.as_str());
        // S2.13 settle audit (XO ruling (A)): exactly one settle record, op 6 under code 145, its digest the
        // bundle_digest
        assert_eq!(
            dev_session_ops(&b, &ds),
            vec![(68, 6, Some(1), String::new()), (145, 6, Some(1), digest)]
        );
        assert_eq!(
            dev_session_outcomes(&b, &ds),
            vec![(68, "succeeded".to_owned()), (145, "succeeded".to_owned())]
        );
    });
}

/// S2.13 PR-4 slice 1, `POST D/bundles` DENY halves. In an active session: the card's refusal
/// (`CON_ACTION_NOT_DELEGATED`, 403) is answered unchanged and the bundle is recorded `failed` with that `detail_code`,
/// no digest, no capture time and no document; a contribution at another epoch, and an answer that does not decode,
/// are 500 `ERR_INTERNAL` with the bundle `failed` the same way. In a `created` session over the same card the bundle
/// is recorded `requested` and nothing is sent to the card (its next frame is the PONG of a PING).
#[test]
#[allow(clippy::too_many_lines)]
fn dev_bundles_create_settles_failed_on_a_card_refusal_and_a_created_session_asks_no_card() {
    use nv_stx_console_proto::envelope::DEV_BUNDLES_CAPTURE_OP;
    rt().block_on(async {
        let b = bed("chan-dev-bundle-deny").await;
        b.console.channels.set_heartbeat_ms(20_000);
        let g = 3;
        let card = Card::new(&b.console, 0x59, g);
        delegate_dev(&b.console, &card.node);
        let active = bundle_session(&b, &card.node, &["bundles"]).await;
        let created = bundle_session(&b, &card.node, &["bundles"]).await;
        let mut s = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, true, ModeCode::Development, 5),
        )
        .await;
        let (st, body) = start_session(&b, &active).await;
        assert_eq!(st, 200, "{body}");
        let create = |ds: &str| {
            let (http, addr, req) = (
                b.http.clone(),
                b.addr,
                admin_req(
                    "POST",
                    &format!("/dev/v1/sessions/{ds}/bundles"),
                    &b.token,
                    r#"{"label": "repro-1"}"#,
                ),
            );
            tokio::spawn(async move { ask(&http, addr, req).await.unwrap() })
        };
        let failed = |v: &serde_json::Value, code: &str| {
            assert_eq!(
                (
                    v["state"].clone(),
                    v["detail_code"].clone(),
                    v["bundle_digest"].clone(),
                    v["captured_at"].clone(),
                    v.get("document").is_none()
                ),
                (
                    "failed".into(),
                    code.into(),
                    serde_json::Value::Null,
                    serde_json::Value::Null,
                    true
                ),
                "{v}"
            );
        };

        // the card refuses: its code unchanged, the bundle failed
        let p = create(&active);
        let (stream, req) = s.dev_request_of(DEV_BUNDLES_CAPTURE_OP).await;
        s.refuse(stream, &req, 403, con::CON_ACTION_NOT_DELEGATED);
        let (st, body) = p.await.unwrap();
        assert_eq!(
            (st, detail_code(&body).as_str()),
            (403, "CON_ACTION_NOT_DELEGATED"),
            "{body}"
        );
        let (st, v) = admin_get(&b, &format!("/dev/v1/sessions/{active}/bundles/1")).await;
        assert_eq!(st, 200, "{v}");
        failed(&v, "CON_ACTION_NOT_DELEGATED");
        let rec = b
            .console
            .store()
            .read(|e| {
                e.bundles
                    .iter()
                    .find(|x| x.session == active && x.seq == 1)
                    .cloned()
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            (rec.document, rec.bundle_digest, rec.captured_unix_ms),
            (None, None, None)
        );

        // a contribution at another epoch, and one that does not decode: ERR_INTERNAL, failed
        for (seq, answer) in [
            (2, bundle_contribution(6).encode().unwrap()),
            (3, vec![0xff]),
        ] {
            let p = create(&active);
            let (stream, req) = s.dev_request_of(DEV_BUNDLES_CAPTURE_OP).await;
            s.respond(stream, &inline_ok(&req, answer));
            let (st, body) = p.await.unwrap();
            assert_eq!(
                (st, detail_code(&body).as_str()),
                (500, "ERR_INTERNAL"),
                "{body}"
            );
            let (st, v) = admin_get(&b, &format!("/dev/v1/sessions/{active}/bundles/{seq}")).await;
            assert_eq!(st, 200, "{v}");
            failed(&v, "ERR_INTERNAL");
        }

        // a created session: recorded requested, and the card is asked nothing
        let (st, body) = create(&created).await.unwrap();
        assert_eq!(st, 201, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            (
                v["state"].clone(),
                v["detail_code"].clone(),
                v["bundle_digest"].clone(),
                v.get("document").is_none()
            ),
            (
                "requested".into(),
                serde_json::Value::Null,
                serde_json::Value::Null,
                true
            ),
            "{body}"
        );
        s.still_up().await;
        let (st, one) = admin_get(&b, &format!("/dev/v1/sessions/{created}/bundles/1")).await;
        assert_eq!((st, one), (200, v));
    });
}

/// S2.11 slice 3, `POST D/cards/{node_id}/profiles`. ALLOW: the owner's active session, for the card it pinned: the
/// console sends `dev.profiles.start` (group `dev`, key 14 at the pinned epoch, a fresh `con-dev-profile-{ds}-…` key,
/// TTL 8.5 s, the body `{1: installation_id, 2: seconds, 3: hz}`, hz 99 when absent) and renders the card's answer as
/// `{capture_id, size, sha256, seconds, hz}`; no C1 record. The card's refusal passes through. DENY, nothing sent: a
/// malformed body (seconds 0 or 6, hz 0 or 1000, no seconds, an unknown member); a card the session did not pin (the
/// concealed 404).
#[test]
#[allow(clippy::too_many_lines)]
fn dev_profiles_start_relays_to_the_pinned_card_and_renders_its_answer() {
    use nv_stx_console_proto::envelope::{
        DEV_PROFILES_START_OP, DevProfileStart, DevProfileStarted,
    };
    use nv_stx_types::id::{CaptureId, InstallationId};
    rt().block_on(async {
        let b = bed("chan-dev-profile-start").await;
        b.console.channels.set_heartbeat_ms(20_000);
        let g = 3;
        let card = Card::new(&b.console, 0x58, g);
        let other = Card::new(&b.console, 0x59, g);
        delegate_dev(&b.console, &card.node);
        let node = card.node.to_text();
        let ds = dev_session(&b, &card.node).await;
        let mut s = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, true, ModeCode::Development, 5),
        )
        .await;
        let (st, body) = start_session(&b, &ds).await;
        assert_eq!(st, 200, "{body}");
        let inst = InstallationId::from_bytes([0x1a; 16]).unwrap();
        let start = |d: &str, n: &str, body: &str| {
            let (http, addr, token) = (b.http.clone(), b.addr, b.token.clone());
            let req = admin_req(
                "POST",
                &format!("/dev/v1/sessions/{d}/cards/{n}/profiles"),
                &token,
                body,
            );
            tokio::spawn(async move { ask(&http, addr, req).await.unwrap() })
        };
        let c1_before = b
            .console
            .store()
            .read(crate::store::tests::c1_view)
            .unwrap()
            .len();

        // ALLOW: hz given, and hz absent (99)
        let cp = CaptureId::from_bytes([0x0c; 16]).unwrap();
        let mut keys = Vec::new();
        for (body, seconds, hz) in [
            (
                serde_json::json!({"installation_id": inst.to_text(), "seconds": 5, "hz": 999}),
                5_u64,
                999_u64,
            ),
            (
                serde_json::json!({"installation_id": inst.to_text(), "seconds": 1}),
                1,
                99,
            ),
        ] {
            let p = start(&ds, &node, &body.to_string());
            let (stream, req) = s.dev_request_of(DEV_PROFILES_START_OP).await;
            let d = req.dev.clone().expect("key 14");
            assert_eq!(
                (
                    req.action_group,
                    req.ttl_ms,
                    d.node_id,
                    d.development_epoch.get(),
                    d.ttl_ms
                ),
                (ActionGroup::Dev, 8_500, card.node, 5, 8_500)
            );
            let key = req.operation_key.clone().expect("a mutation carries key 9");
            let token = key
                .strip_prefix(&format!("con-dev-profile-{ds}-"))
                .expect("the profile key form");
            assert!(
                token.len() == 32 && token.bytes().all(|c| c.is_ascii_hexdigit()),
                "{key}"
            );
            keys.push(key);
            let BodyDescriptor::Inline(sent) = &req.body else {
                panic!("inline body")
            };
            assert_eq!(
                DevProfileStart::decode(sent).unwrap(),
                DevProfileStart {
                    installation_id: inst,
                    seconds,
                    hz,
                    critical_keys: Vec::new(),
                }
            );
            let answer = DevProfileStarted {
                capture_id: cp,
                size: 65_536,
                sha256: [0xab; 32],
                seconds,
                hz,
                critical_keys: Vec::new(),
            };
            s.respond(stream, &inline_ok(&req, answer.encode().unwrap()));
            let (st, body) = p.await.unwrap();
            assert_eq!(st, 200, "{body}");
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(
                v,
                serde_json::json!({
                    "capture_id": cp.to_text(),
                    "size": "65536",
                    "sha256": "ab".repeat(32),
                    "seconds": seconds.to_string(),
                    "hz": hz.to_string(),
                }),
                "{body}"
            );
        }
        assert_ne!(keys[0], keys[1], "each profile is a new operation");
        assert_eq!(
            b.console
                .store()
                .read(crate::store::tests::c1_view)
                .unwrap()
                .len(),
            c1_before
        );

        // the card's refusal passes through with its code
        let good = serde_json::json!({"installation_id": inst.to_text(), "seconds": 2}).to_string();
        let p = start(&ds, &node, &good);
        let (stream, req) = s.dev_request_of(DEV_PROFILES_START_OP).await;
        s.refuse(stream, &req, 409, con::CON_MODE_EPOCH_STALE);
        let (st, body) = p.await.unwrap();
        assert_eq!(
            (st, detail_code(&body).as_str()),
            (409, "CON_MODE_EPOCH_STALE"),
            "{body}"
        );

        // DENY: a malformed body, nothing sent
        let i = inst.to_text();
        for bad in [
            serde_json::json!({"installation_id": i, "seconds": 0}),
            serde_json::json!({"installation_id": i, "seconds": 6}),
            serde_json::json!({"installation_id": i, "seconds": 2, "hz": 0}),
            serde_json::json!({"installation_id": i, "seconds": 2, "hz": 1000}),
            serde_json::json!({"installation_id": i}),
            serde_json::json!({"installation_id": i, "seconds": 2, "pid": 1}),
            serde_json::json!({"installation_id": cp.to_text(), "seconds": 2}),
        ] {
            let (st, body) = start(&ds, &node, &bad.to_string()).await.unwrap();
            assert_eq!(
                (st, detail_code(&body).as_str()),
                (400, "ERR_MALFORMED_MESSAGE"),
                "{bad}: {body}"
            );
        }
        s.still_up().await;

        // DENY: a card the session did not pin; nothing sent
        let (st, body) = start(&ds, &other.node.to_text(), &good).await.unwrap();
        assert_eq!((st, detail_code(&body)), (404, String::new()), "{body}");
        s.still_up().await;
    });
}

/// nv-stx3's ruling (3), 10 November 2026: `GET D/cards/{node_id}/capabilities` and `…/state` are `dev.session` read
/// rows of the action gate, through the real route. ALLOW: the session's owner, demoted to console.read-only, reads
/// both (200, the card's answer). DENY: as console.read-only, `D/start` and `D/stop` stay console.admin (403
/// `AUZ_DENIED`, the session stays `active`); with a role that holds no `dev.session` row (an unknown role code) both
/// reads are 403 `AUZ_DENIED` before anything is sent to the card.
#[test]
#[allow(clippy::too_many_lines)]
fn dev_card_reads_are_read_rows_and_start_and_stop_stay_console_admin() {
    use crate::store::{ConsoleRole as AdminRole, DevSessionState};
    use nv_stx_console_proto::envelope::{
        DEV_STATE_SNAPSHOT_OP, DevCapabilities, DevStateSnapshot,
    };
    use nv_stx_types::id::PrincipalId;
    rt().block_on(async {
        let b = bed("chan-dev-read-role").await;
        b.console.channels.set_heartbeat_ms(20_000);
        let g = 3;
        let card = Card::new(&b.console, 0x4f, g);
        delegate_dev(&b.console, &card.node);
        let node = card.node.to_text();
        let ds = dev_session(&b, &card.node).await;
        let mut s = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, true, ModeCode::Development, 5),
        )
        .await;
        let (st, body) = start_session(&b, &ds).await;
        assert_eq!(st, 200, "{body}");
        let read = |what: &'static str| {
            let (http, addr, token, ds, node) =
                (b.http.clone(), b.addr, b.token.clone(), ds.clone(), node.clone());
            tokio::spawn(async move {
                ask(
                    &http,
                    addr,
                    format!(
                        "GET /dev/v1/sessions/{ds}/cards/{node}/{what} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\r\n"
                    ),
                )
                .await
                .unwrap()
            })
        };
        let inline = |req: &ChannelRequest, body: Vec<u8>| ChannelResponse {
            request_id: req.request_id,
            http_status: 200,
            error: None,
            headers: Vec::new(),
            operation_id: None,
            body: BodyDescriptor::Inline(body),
            critical_keys: Vec::new(),
        };
        let owner = PrincipalId::parse_text(
            &b.console
                .store()
                .read(|e| e.session(&ds).map(|x| x.created_by.clone()))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        b.console
            .store()
            .set_role(owner, AdminRole::ReadOnly)
            .unwrap();

        // ALLOW: console.read-only reads the card's capabilities
        let p = read("capabilities");
        let (stream, req) = s.dev_request().await;
        let caps = DevCapabilities {
            ops: vec!["dev.capabilities.get".to_owned()],
            ..DevCapabilities::default()
        };
        s.respond(stream, &inline(&req, caps.encode().unwrap()));
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"ops": ["dev.capabilities.get"], "debug": [], "faults": []})
        );

        // ALLOW: and its state
        let p = read("state");
        let (stream, req) = s.dev_request_of(DEV_STATE_SNAPSHOT_OP).await;
        let snapshot = DevStateSnapshot {
            binding_generation: NonZeroU64::new(g).unwrap(),
            credential_generation: NonZeroU64::MIN,
            delegation_revision: 2,
            key_epoch: 1,
            mode: ModeCode::Development,
            development_epoch: NonZeroU64::new(5).unwrap(),
            journal_high_seq: 9,
            loaded_core: None,
            critical_keys: Vec::new(),
        };
        s.respond(stream, &inline(&req, snapshot.encode().unwrap()));
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!((v["mode"].clone(), v["development_epoch"].clone()), (serde_json::json!("development"), serde_json::json!("5")));

        // DENY: D/start and D/stop stay console.admin; the session is still active
        for verb in ["start", "stop"] {
            let (st, body) = ask(
                &b.http,
                b.addr,
                admin_req("POST", &format!("/dev/v1/sessions/{ds}/{verb}"), &b.token, ""),
            )
            .await
            .unwrap();
            assert_eq!(
                (st, detail_code(&body).as_str()),
                (403, "AUZ_DENIED"),
                "{verb}: {body}"
            );
        }
        assert_eq!(
            b.console
                .store()
                .read(|e| e.session(&ds).map(|x| x.state))
                .unwrap(),
            Some(DevSessionState::Active)
        );

        // DENY: a role without dev.session (an unknown role code): both reads refused before the card is asked
        b.console
            .store()
            .set_role(owner, AdminRole::Unknown(9))
            .unwrap();
        for what in ["capabilities", "state"] {
            let (st, body) = read(what).await.unwrap();
            assert_eq!(
                (st, detail_code(&body).as_str()),
                (403, "AUZ_DENIED"),
                "{what}: {body}"
            );
        }
        // the next frame the card sees is the PONG to its PING: no dev.* REQUEST was sent
        s.still_up().await;
    });
}

/// WP-D1-01 T5 (console half; SEAM-23 §3.15.3, INV-CON-51): desired-state receipts over the live session, against a
/// card double that verifies each receipt against the console's desired-state key (read from its key store) and checks
/// the signed payload against a `DeviceDesiredState` CBOR built here from nv-stx-dcbor values, never the console's
/// encoder.
///
/// - DENY: a session that did not offer `channel.desired-state-receipt` gets no receipt; the PUT answers `pending`.
/// - ALLOW (on reconnect): a session that offers it gets the pending receipt as its first REQUEST; the card's 200
///   settles it `delivered`.
/// - ALLOW (live): a PUT on a live session waits for the card's 200 and answers `delivered`; GET reads it back.
/// - DENY (refused): the card's refusal is stored and shown with its code.
/// - ALLOW (lost answer): a receipt pending while the card was offline is settled `delivered`, with no send, by a HELLO
///   whose key 24 reports the revision; the view shows that revision as `desired_state_revision_seen`.
#[test]
#[allow(clippy::too_many_lines)]
fn desired_state_receipts_are_signed_sent_and_settled_over_the_live_session() {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    use nv_stx_console_proto::envelope::DESIRED_STATE_PUT_OP;
    use nv_stx_console_proto::receipt::{DesiredStatePut, DesiredStateReceipt};
    use nv_stx_dcbor::DValue;

    const CORE: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    let core = FeatureSet::EMPTY.with(feature::CHANNEL_CORE);
    let offered = core.with(feature::CHANNEL_DESIRED_STATE_RECEIPT);
    // the digest the receipt must sign: SHA-256 of {1: revision, 2: "manual", ? 3: core, 4: [], 5: []}
    let expected_digest = |revision: u64, with_core: bool| {
        let mut m = vec![
            (DValue::Uint(1), DValue::Uint(revision)),
            (DValue::Uint(2), DValue::text("manual")),
        ];
        if with_core {
            m.push((DValue::Uint(3), DValue::text(CORE)));
        }
        m.push((DValue::Uint(4), DValue::Array(Vec::new())));
        m.push((DValue::Uint(5), DValue::Array(Vec::new())));
        let bytes = nv_stx_dcbor::encode(&DValue::Map(m)).unwrap();
        <[u8; 32]>::try_from(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes).as_ref())
            .unwrap()
    };
    // the card double's half: the next REQUEST must be a con.desired_state.put whose receipt the desired-state key
    // signed for this card (`node`, binding generation `g`, console `console_id`)
    async fn take_receipt(
        s: &mut Session,
        spki: &[u8],
        console_id: ConsoleId,
        node: NodeId,
        g: u64,
    ) -> (u64, ChannelRequest, DesiredStateReceipt) {
        let (h, body) = tokio::time::timeout(Duration::from_secs(5), s.next_non_ping())
            .await
            .expect("a REQUEST in 5 s")
            .expect("REQUEST");
        assert_eq!(h.frame_type, FrameType::Request, "{h:?}");
        assert_eq!(h.stream_id % 2, 1, "console streams are odd");
        let req = ChannelRequest::decode(&body).unwrap();
        assert_eq!(req.op, ChannelOp::Named(DESIRED_STATE_PUT_OP.to_owned()));
        assert_eq!(req.action_group, ActionGroup::Observe);
        assert_eq!(req.binding_generation.get(), g);
        let BodyDescriptor::Inline(raw) = &req.body else {
            panic!("inline body")
        };
        let put = DesiredStatePut::decode(raw).unwrap();
        let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, spki);
        let r = DesiredStateReceipt::verify(&put.receipt, |tbs, sig| key.verify(tbs, sig).is_ok())
            .expect("signed by the desired-state key");
        assert_eq!(
            (r.console_id, r.node_id, r.binding_generation.get()),
            (console_id, node, g)
        );
        assert_eq!(
            req.operation_key.as_deref(),
            Some(format!("con-desired-g{g}-r{}", r.revision).as_str())
        );
        (h.stream_id, req, r)
    }
    rt().block_on(async {
        let d = scratch("chan-receipts");
        let b = bed_at(&d, None).await;
        // the card answers no PING while the administrator's PUTs and GETs run between its frames: only the receipts
        // are under test, never R-C7's silence. At `HB_MS` the console closed the silent card after 3 x 60 ms under
        // fsync load (InactiveStreamId on the next PING or RESPONSE: 64 of 64 runs, 12 November 2026). R-C7 keeps its
        // own test at `HB_MS`
        b.console.channels.set_heartbeat_ms(VIEW_HB_MS);
        let ds_spki = FileKeyStore::open(d.join(crate::KEYS_DIR))
            .unwrap()
            .public_key_spki(crate::api::issuer::DESIRED_STATE_KEY)
            .unwrap();
        let g = 3;
        let card = Card::new(&b.console, 0x5e, g);
        let c = h2_client(&b.server_cert, card.certified(card.chain.clone()));
        let path = format!(
            "/v1/system/registered-devices/{}/desired-state",
            card.node.to_text()
        );
        let put = |rev: u64, body: &'static str| {
            let (http, addr, token, path) = (b.http.clone(), b.addr, b.token.clone(), path.clone());
            tokio::spawn(async move {
                ask(
                    &http,
                    addr,
                    format!(
                        "PUT {path} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\nif-match: \"r{rev}\"\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                        body.len()
                    ),
                )
                .await
                .unwrap()
            })
        };
        let get = || async {
            let (st, body) = ask(
                &b.http,
                b.addr,
                format!(
                    "GET {path} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {}\r\n\r\n",
                    b.token
                ),
            )
            .await
            .unwrap();
            assert_eq!(st, 200, "{body}");
            serde_json::from_str::<serde_json::Value>(&body).unwrap()
        };
        let await_receipt = |want: serde_json::Value| {
            let get = &get;
            async move {
                let until = Instant::now() + Duration::from_secs(3);
                loop {
                    let v = get().await;
                    if v["receipt"] == want {
                        return v;
                    }
                    assert!(Instant::now() < until, "receipt never {want}: {v}");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        };
        let ok = |s: &mut Session, stream: u64, req: &ChannelRequest| {
            s.respond(
                stream,
                &ChannelResponse {
                    request_id: req.request_id,
                    http_status: 200,
                    error: None,
                    headers: Vec::new(),
                    operation_id: None,
                    body: BodyDescriptor::Empty,
                    critical_keys: Vec::new(),
                },
            );
        };
        let goaway = |s: &mut Session| {
            s.send(
                FrameType::GoAway,
                &GoAway {
                    last_accepted_stream: 0,
                    reason: 0,
                    retry_after_ms: 0,
                }
                .encode()
                .unwrap(),
            );
        };

        // DENY: a session without channel.desired-state-receipt gets no receipt; the PUT answers pending
        let (_, s, _) = open(&c, b.addr, &card.node, g).await.unwrap();
        let mut s = s.unwrap();
        let ack = handshake(&mut s, &hello(&card, b.console_id, g, BINDING)).await;
        assert_eq!(ack.features_enabled, Some(core));
        let (st, body) = put(0, r#"{"core":"sha256:1111111111111111111111111111111111111111111111111111111111111111"}"#)
            .await
            .unwrap();
        assert_eq!(st, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["receipt"], serde_json::json!({"revision": 1, "state": "pending"}), "{body}");
        s.still_up().await;
        goaway(&mut s);
        await_state(&b.http, b.addr, &b.token, &card.node, "disconnected").await;

        // ALLOW (on reconnect): offered and enabled; the pending receipt of revision 1 is the first REQUEST
        let (_, s, _) = open(&c, b.addr, &card.node, g).await.unwrap();
        let mut s = s.unwrap();
        let mut h = hello(&card, b.console_id, g, BINDING);
        h.features_supported = offered;
        let ack = handshake(&mut s, &h).await;
        assert_eq!(ack.features_enabled, Some(offered));
        let (stream, req, r) = take_receipt(&mut s, &ds_spki, b.console_id, card.node, g).await;
        assert_eq!((r.revision.get(), r.digest), (1, expected_digest(1, true)));
        ok(&mut s, stream, &req);
        let v = await_receipt(serde_json::json!({"revision": 1, "state": "delivered"})).await;
        assert!(v.get("desired_state_revision_seen").is_none(), "{v}");

        // ALLOW (live): the PUT waits for the card's 200 and answers delivered; GET reads it back
        let pending = put(1, "{}");
        let (stream, req, r) = take_receipt(&mut s, &ds_spki, b.console_id, card.node, g).await;
        assert_eq!((r.revision.get(), r.digest), (2, expected_digest(2, false)));
        ok(&mut s, stream, &req);
        let (st, body) = pending.await.unwrap();
        assert_eq!(st, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["receipt"], serde_json::json!({"revision": 2, "state": "delivered"}), "{body}");
        assert_eq!(get().await["receipt"], v["receipt"]);

        // DENY (refused): the card's refusal is stored with its code, and the session stays up
        let pending = put(2, "{}");
        let (stream, req, r) = take_receipt(&mut s, &ds_spki, b.console_id, card.node, g).await;
        assert_eq!(r.revision.get(), 3);
        s.refuse(stream, &req, 403, con::CON_REPLAY_REJECTED);
        let (st, body) = pending.await.unwrap();
        assert_eq!(st, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v["receipt"],
            serde_json::json!({"revision": 3, "state": "refused", "code": "CON_REPLAY_REJECTED"}),
            "{body}"
        );
        s.still_up().await;
        goaway(&mut s);
        await_state(&b.http, b.addr, &b.token, &card.node, "disconnected").await;

        // ALLOW (lost answer): revision 4 is pending while offline; a HELLO reporting 4 in key 24 settles it delivered
        // with no send
        let (st, body) = put(3, "{}").await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["receipt"],
            serde_json::json!({"revision": 4, "state": "pending"})
        );
        let (_, s, _) = open(&c, b.addr, &card.node, g).await.unwrap();
        let mut s = s.unwrap();
        h.desired_state_revision_seen = Some(4);
        handshake(&mut s, &h).await;
        s.still_up().await;
        let v = get().await;
        assert_eq!(v["receipt"], serde_json::json!({"revision": 4, "state": "delivered"}), "{v}");
        assert_eq!(v["desired_state_revision_seen"], 4, "{v}");
    });
}

/// S2.11 slice 2b, `GET D/cards/{node_id}/dumps/{capture_id}/core?offset=&length=`. ALLOW: the owner's active
/// session, for the card it pinned: the console sends `dev.dumps.fetch` (group `dev`, no operation key, key 14 at the
/// pinned epoch, the read TTL) with the capture, offset and length, and renders the chunk as hex with the recorded
/// digest. DENY: a length of 0 or above 61440, a missing or reordered query and a bad capture ID are 400 with nothing
/// sent; a card answer for another offset is a 500, never relayed; a card the session did not pin is the concealed 404.
#[test]
#[allow(clippy::too_many_lines)]
fn dev_dump_fetch_relays_one_chunk_of_the_pinned_cards_core() {
    use nv_stx_console_proto::envelope::{DEV_DUMPS_FETCH_OP, DevDumpChunk, DevDumpFetch};
    use nv_stx_types::id::CaptureId;
    rt().block_on(async {
        let b = bed("chan-dev-dump-fetch").await;
        b.console.channels.set_heartbeat_ms(20_000);
        let g = 3;
        let card = Card::new(&b.console, 0x56, g);
        let other = Card::new(&b.console, 0x57, g);
        delegate_dev(&b.console, &card.node);
        let node = card.node.to_text();
        let ds = dev_session(&b, &card.node).await;
        let mut s = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, true, ModeCode::Development, 5),
        )
        .await;
        let (st, body) = start_session(&b, &ds).await;
        assert_eq!(st, 200, "{body}");
        let cp = CaptureId::from_bytes([0x0e; 16]).unwrap();
        let get = |n: String, tail: String| {
            let (http, addr, token, ds) = (b.http.clone(), b.addr, b.token.clone(), ds.clone());
            tokio::spawn(async move {
                ask(
                    &http,
                    addr,
                    format!(
                        "GET /dev/v1/sessions/{ds}/cards/{n}/dumps/{tail} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\r\n"
                    ),
                )
                .await
                .unwrap()
            })
        };
        let core = |q: &str| format!("{}/core?{q}", cp.to_text());
        // ALLOW: offset 0 carries the recorded digest
        let p = get(node.clone(), core("offset=0&length=61440"));
        let (stream, req) = s.dev_request_of(DEV_DUMPS_FETCH_OP).await;
        let d = req.dev.clone().expect("key 14");
        assert_eq!(
            (
                req.action_group,
                req.operation_key.is_none(),
                req.ttl_ms,
                d.node_id,
                d.development_epoch.get()
            ),
            (ActionGroup::Dev, true, 5_000, card.node, 5)
        );
        let BodyDescriptor::Inline(sent) = &req.body else {
            panic!("an inline body")
        };
        let f = DevDumpFetch::decode(sent).unwrap();
        assert_eq!((f.capture_id, f.offset, f.length), (cp, 0, 61_440));
        let chunk = DevDumpChunk {
            offset: 0,
            data: vec![0xde, 0xad],
            total: u64::MAX,
            sha256: Some([0xe3; 32]),
            critical_keys: Vec::new(),
        };
        s.respond(stream, &inline_ok(&req, chunk.encode().unwrap()));
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({
                "offset": "0",
                "total": "18446744073709551615",
                "data_hex": "dead",
                "sha256": "e3".repeat(32),
            })
        );
        // DENY: a bad query or capture ID is malformed, and nothing is sent (the next card request is the one below)
        for tail in [
            core("offset=0&length=0"),
            core("offset=0&length=61441"),
            core("length=1&offset=0"),
            core("offset=0"),
            core("offset=0&length=1&x=1"),
            "nd_bad/core?offset=0&length=1".to_owned(),
        ] {
            let (st, body) = get(node.clone(), tail.clone()).await.unwrap();
            assert_eq!(
                (st, detail_code(&body)),
                (400, "ERR_MALFORMED_MESSAGE".to_owned()),
                "{tail}: {body}"
            );
        }
        // DENY: a card answer for another offset is never relayed
        let p = get(node.clone(), core("offset=61440&length=10"));
        let (stream, req) = s.dev_request_of(DEV_DUMPS_FETCH_OP).await;
        let later = DevDumpChunk {
            offset: 5,
            data: vec![0x77],
            total: 9,
            sha256: None,
            critical_keys: Vec::new(),
        };
        s.respond(stream, &inline_ok(&req, later.encode().unwrap()));
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 500, "{body}");
        assert!(!body.contains("data_hex"), "{body}");
        // DENY: a card the session did not pin
        let (st, body) = get(other.node.to_text(), core("offset=0&length=1")).await.unwrap();
        assert_eq!((st, detail_code(&body)), (404, String::new()), "{body}");
        s.still_up().await;
    });
}

/// WP-D1-13 task 3 (safety), `POST D/stop` disarms the session's faults on the card:
/// - ALLOW: a fault the card armed (over its live session) is disarmed by the owner's stop: the card receives
///   `dev.faults.disarm` for that seq, at the pinned epoch, under the remove's operation key, and once it answers the
///   stop is 200 and `faults list` shows the fault `removed` (the card's hits and disarm state), none `armed`; the
///   stop wrote the remove's `con.dev_session.fault` record (action 92, op 2).
/// - An unreachable card (its channel gone) never leaves a record reading `armed`: the stop completes (200) and the
///   record reads `unknown` with `CON_CHANNEL_DISCONNECTED`.
/// - DENY: another administrator's session is the concealed 404 to this caller's stop and nothing is sent for it (the
///   card's next request is this session's own disarm); this session's stop disarms only its own faults, and the
///   other session's armed fault on the same card stays `armed`.
#[test]
#[allow(clippy::too_many_lines)]
fn dev_session_stop_disarms_its_armed_faults_on_the_card() {
    use crate::store::{DevFault, DevSession, FaultState, Rec};
    use nv_stx_console_proto::envelope::{
        DEV_FAULTS_ARM_OP, DEV_FAULTS_DISARM_OP, DevFaultArmed, DevFaultDisarm, DevFaultDisarmed,
        FaultArmState, FaultDisarmState,
    };
    use nv_stx_types::id::{DevSessionId, PrincipalId};
    rt().block_on(async {
        let b = bed("chan-dev-stop-faults").await;
        b.console.channels.set_heartbeat_ms(20_000);
        let g = 3;
        let card = Card::new(&b.console, 0x5d, g);
        delegate_dev(&b.console, &card.node);
        let node = card.node.to_text();
        let mine = bundle_session(&b, &card.node, &["faults"]).await;
        let down = bundle_session(&b, &card.node, &["faults"]).await;
        let racing = bundle_session(&b, &card.node, &["faults"]).await;
        let mut s = connect(
            &b,
            &card,
            g,
            &dev_hello(&card, &b, g, true, ModeCode::Development, 5),
        )
        .await;
        for ds in [&mine, &down, &racing] {
            let (st, body) = start_session(&b, ds).await;
            assert_eq!(st, 200, "{body}");
        }
        let send = |method: &'static str, path: String, body: String| {
            let (http, addr, req) = (
                b.http.clone(),
                b.addr,
                admin_req(method, &path, &b.token, &body),
            );
            tokio::spawn(async move { ask(&http, addr, req).await.unwrap() })
        };
        let fault = serde_json::json!({
            "failpoint": "mgt.journal.after_persist_before_reply",
            "target": {"node_id": node, "service": "nv-stx-agent"},
            "action": "crash",
            "trigger": "always",
            "lifetime": {"max_hits": 3, "expires_ms": 60000},
        })
        .to_string();
        // each session arms one fault through the card
        for ds in [&mine, &down] {
            let p = send(
                "POST",
                format!("/dev/v1/sessions/{ds}/faults"),
                fault.clone(),
            );
            let (stream, req) = s.dev_request_of(DEV_FAULTS_ARM_OP).await;
            let armed = DevFaultArmed {
                armed_id: NonZeroU64::new(11).unwrap(),
                expires_in_ms: 60_000,
                state: FaultArmState::Armed,
                critical_keys: Vec::new(),
            };
            s.respond(stream, &inline_ok(&req, armed.encode().unwrap()));
            let (st, body) = p.await.unwrap();
            assert_eq!(st, 201, "{body}");
        }
        // another administrator's session on the same card, with a fault the card armed
        let theirs = DevSessionId::from_bytes([0x5e; 16]).unwrap().to_text();
        let (x, f) = b
            .console
            .store()
            .read(|e| {
                (
                    e.session(&mine).cloned().unwrap(),
                    e.faults
                        .iter()
                        .find(|f| f.session == mine)
                        .cloned()
                        .unwrap(),
                )
            })
            .unwrap();
        assert_eq!(f.state, FaultState::Armed);
        // a fault of `racing` whose arm is still in flight (requested) when that session stops
        let raced = DevFault {
            session: racing.clone(),
            state: FaultState::Requested,
            ..f.clone()
        };
        b.console
            .store()
            .transact(|_| Ok::<_, ()>((vec![Rec::Fault(raced)], ())))
            .unwrap();
        b.console
            .store()
            .transact(|_| {
                Ok::<_, ()>((
                    vec![
                        Rec::Session(DevSession {
                            id: theirs.clone(),
                            created_by: PrincipalId::from_bytes([0x5f; 16]).unwrap().to_text(),
                            ..x
                        }),
                        Rec::Fault(DevFault {
                            session: theirs.clone(),
                            ..f
                        }),
                    ],
                    (),
                ))
            })
            .unwrap();
        let list = |ds: &str| {
            let (bed, ds) = (&b, ds.to_owned());
            async move {
                let (st, v) = admin_get(bed, &format!("/dev/v1/sessions/{ds}/faults")).await;
                assert_eq!(st, 200, "{v}");
                v["items"].as_array().unwrap().clone()
            }
        };
        let fault_state = |ds: &str| {
            b.console
                .store()
                .read(|e| {
                    e.faults
                        .iter()
                        .find(|f| f.session == ds)
                        .map(|f| f.state)
                        .unwrap()
                })
                .unwrap()
        };

        // DENY: this caller's stop of the other administrator's session is the concealed 404, and sends nothing
        let (st, body) = send(
            "POST",
            format!("/dev/v1/sessions/{theirs}/stop"),
            String::new(),
        )
        .await
        .unwrap();
        assert_eq!((st, detail_code(&body)), (404, String::new()), "{body}");

        // ALLOW: the owner's stop sends the card the disarm of seq 1 (the card's next request: nothing went for theirs)
        let audits_before = dev_session_faults(&b, &mine);
        let p = send(
            "POST",
            format!("/dev/v1/sessions/{mine}/stop"),
            String::new(),
        );
        let (stream, req) = s.dev_request_of(DEV_FAULTS_DISARM_OP).await;
        let d = req.dev.clone().expect("key 14");
        assert_eq!(
            (
                d.dev_session_id.to_text(),
                d.development_epoch.get(),
                req.operation_key.clone()
            ),
            (
                mine.clone(),
                5,
                Some(format!("con-dev-fault-{mine}-1-disarm"))
            )
        );
        let BodyDescriptor::Inline(sent) = &req.body else {
            panic!("{req:?}")
        };
        assert_eq!(DevFaultDisarm::decode(sent).unwrap().seq.get(), 1);
        let answer = DevFaultDisarmed {
            state: FaultDisarmState::Disarmed,
            hits: 2,
            critical_keys: Vec::new(),
        };
        s.respond(stream, &inline_ok(&req, answer.encode().unwrap()));
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 200, "{body}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["state"],
            "stopped"
        );
        let items = list(&mine).await;
        assert_eq!(items.len(), 1, "{items:?}");
        assert_eq!(
            (
                items[0]["state"].clone(),
                items[0]["hits"].clone(),
                items[0]["card_disarm"].clone()
            ),
            ("removed".into(), 2.into(), "disarmed".into()),
            "{items:?}"
        );
        assert!(items.iter().all(|i| i["state"] != "armed"), "{items:?}");
        let audits = dev_session_faults(&b, &mine);
        assert_eq!(audits.len(), audits_before.len() + 1, "{audits:?}");
        assert_eq!(
            audits.last().map(|a| (a.0, a.1)),
            Some((92, 2)),
            "{audits:?}"
        );
        // DENY: the other administrator's armed fault on the same card is untouched
        assert_eq!(fault_state(&theirs), FaultState::Armed);

        // the arm still in flight at the stop and the card answers absent: the disarm may have overtaken the arm, so
        // the record reads unknown (ERR_OUTCOME_UNKNOWN), never removed
        let p = send(
            "POST",
            format!("/dev/v1/sessions/{racing}/stop"),
            String::new(),
        );
        let (stream, req) = s.dev_request_of(DEV_FAULTS_DISARM_OP).await;
        assert_eq!(
            req.dev.clone().expect("key 14").dev_session_id.to_text(),
            racing
        );
        let absent = DevFaultDisarmed {
            state: FaultDisarmState::Absent,
            hits: 0,
            critical_keys: Vec::new(),
        };
        s.respond(stream, &inline_ok(&req, absent.encode().unwrap()));
        let (st, body) = p.await.unwrap();
        assert_eq!(st, 200, "{body}");
        let items = list(&racing).await;
        assert_eq!(
            (items[0]["state"].clone(), items[0]["detail_code"].clone()),
            ("unknown".into(), "ERR_OUTCOME_UNKNOWN".into()),
            "{items:?}"
        );
        assert_eq!(fault_state(&theirs), FaultState::Armed);

        // an unreachable card: the stop completes and the record reads unknown, never armed
        drop(s);
        await_state(&b.http, b.addr, &b.token, &card.node, "disconnected").await;
        let (st, body) = send(
            "POST",
            format!("/dev/v1/sessions/{down}/stop"),
            String::new(),
        )
        .await
        .unwrap();
        assert_eq!(st, 200, "{body}");
        let items = list(&down).await;
        assert_eq!(
            (items[0]["state"].clone(), items[0]["detail_code"].clone()),
            ("unknown".into(), "CON_CHANNEL_DISCONNECTED".into()),
            "{items:?}"
        );
        assert_eq!(fault_state(&theirs), FaultState::Armed);
    });
}

/// The `con.dev_session.fault` C1 records of session `ds`: (action, op, seq).
fn dev_session_faults(b: &Bed, ds: &str) -> Vec<(u32, u32, u64)> {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    let id = nv_stx_types::id::DevSessionId::parse_text(ds).unwrap();
    b.console
        .store()
        .read(|e| {
            let views = crate::store::tests::c1_view(e);
            e.c1.iter()
                .zip(views)
                .filter_map(|(r, v)| {
                    let d = nv_stx_telemetry::audit::decode(&r.event).unwrap();
                    let ev = d.event();
                    match ev.details.as_ref().and_then(|x| x.details.clone()) {
                        Some(Details::ConDevSessionFault(x))
                            if x.session_id == id.as_bytes().to_vec() =>
                        {
                            Some((v.action, x.op, x.seq))
                        }
                        _ => None,
                    }
                })
                .collect()
        })
        .unwrap()
}
