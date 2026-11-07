//! The card end of the outbound `nvcc/1` channel (S1.9 C1b-2; SEAM-23 §3.8 OD-CON-02 default binding, §3.9, §3.10;
//! owner rulings R-C3, R-C6, R-C7, R-C8 and R-C9 of 7 November 2026).
//!
//! - **When.** One channel task per card, on the agent's long-lived runtime ([`super::console::ConsoleHost`]'s
//!   handle): started when a binding activates and, at agent start, for the binding already active. A newer activation
//!   replaces it; dropping the host ends it. A binding with `channel_enabled` false (key 15) never dials (SEAM-23
//!   INV-CON-12). The task holds a snapshot of the binding ([`ChannelTarget`]) and no host lock across an await.
//! - **Transport** (R-C9). TLS 1.3 through [`console_channel_client_config`]: the binding's console pin
//!   (`ConsolePinVerifier`), ALPN exactly `h2`, no early data, no resumption, and the client certificate = the stored
//!   `0x8021` key 9 chain `[leaf, CA]` signed by `MK` in the key store (never exported). h2 with a 16 KiB header-list
//!   limit, then `POST /v1/system/registered-devices/{node}/channel` with the channel content type and the two
//!   generation headers; anything but `200` with that content type closes.
//! - **HELLO** offers `channel.core` only and requires nothing (R-C3). **HELLO_ACK** is checked ([`check_ack`], R-C6):
//!   no required feature this card does not know (`SESSION_ERROR(ERR_UNKNOWN_REQUIRED_CAPABILITY)`), the console ID is
//!   the binding's key 5 (`CON_WRONG_CONSOLE`), the binding generation echo is the binding's (`CON_BINDING_STALE`);
//!   each failure sends that `SESSION_ERROR` and closes.
//! - **Session** (R-C7). The card PINGs every `heartbeat_ms` of the HELLO_ACK and answers every PING with its PONG; a
//!   console silent for 3 × `heartbeat_ms` is dead. GOAWAY, SESSION_ERROR, an ended body or a lost connection close
//!   the session, and the card reconnects after a jittered backoff from [`ChannelTiming::backoff_base`] doubling up to
//!   [`ChannelTiming::backoff_cap`] (1 s → 60 s in production); a session that reached HELLO_ACK resets it.
//! - **Bounded output.** Outgoing frames are small (HELLO, PING, PONG, SESSION_ERROR); a console that stops reading
//!   cannot make the card buffer more than [`OUTGOING_LIMIT`] past the stream's send capacity: past it the session
//!   closes and reconnects.
//! - **View** (R-C8): [`ChannelState`] says whether a session is up, in memory only.
//!
//! Logs: one info when a session is up (its session ID), one warn per close with its cause; never a key, a nonce or a
//! certificate.

use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use bytes::Bytes;
use h2::{RecvStream, SendStream};
use nv_stx_console_proto::cbor::BodyError;
use nv_stx_console_proto::frame::{
    DEFAULT_MAX_FRAME_BODY, FLAG_END_STREAM, FrameError, FrameHeader, FrameType, HEADER_LEN, Side,
    check_stream,
};
use nv_stx_console_proto::hello::{
    ChannelLimits, FeatureSet, Hello, HelloAck, ModeCode, PROTO_MINOR, ProcessInstance, Readiness,
    feature,
};
use nv_stx_console_proto::session::{
    BINDING_GENERATION_HEADER, CHANNEL_CONTENT_TYPE, CHANNEL_SUFFIX, CREDENTIAL_GENERATION_HEADER,
    GoAway, PING_BODY_LEN, SessionError, StatusFields,
};
use nv_stx_errors::{ErrorCode, con, err, registry};
use nv_stx_identity::node::MK_KEY_NAME;
use nv_stx_identity::tls::console::{
    CONSOLE_CHANNEL_ALPN, ConsolePin, console_channel_client_config,
};
use nv_stx_identity::tls::mgmt::KeyStoreTlsKey;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{ConsoleBindingId, ConsoleId, NodeId};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use super::console_contact::{self, CONNECT_TIMEOUT, Origin, REGISTERED_DEVICES_PATH};
use crate::identity_floors::Keys;

/// R-C7: a console silent for this many heartbeats is dead.
pub(crate) const SILENCE_HEARTBEATS: u64 = 3;
/// The h2 header-list limit the card accepts from the console.
pub(crate) const MAX_HEADER_LIST: u32 = 16 * 1024;
/// The most the card buffers past the stream's send capacity before it closes the session.
pub(crate) const OUTGOING_LIMIT: usize = 16 * 1024;
/// The heartbeat bounds the card applies to a HELLO_ACK's `heartbeat_ms` (a console cannot make it spin or overflow).
const HEARTBEAT_MS: (u64, u64) = (10, 600_000);
/// How long a closing session's last frame may take to leave.
const FLUSH: Duration = Duration::from_secs(1);
/// R-C3: the only feature the card implements in C1b.
const SUPPORTED: FeatureSet = FeatureSet::EMPTY.with(feature::CHANNEL_CORE);

/// The reconnect backoff (R-C7); tests inject short ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChannelTiming {
    /// The first wait after a failed attempt.
    pub(crate) backoff_base: Duration,
    /// The longest wait.
    pub(crate) backoff_cap: Duration,
}

impl ChannelTiming {
    /// Production: 1 s doubling to 60 s.
    pub(crate) const PRODUCTION: Self = Self {
        backoff_base: Duration::from_secs(1),
        backoff_cap: Duration::from_secs(60),
    };
}

/// The wait before the next attempt after `failures` (≥ 1) consecutive failed ones: `base × 2^(failures − 1)` capped,
/// then jittered into `[d / 2, d]` by `jitter`.
pub(crate) fn backoff(t: ChannelTiming, failures: u32, jitter: u64) -> Duration {
    let exp = failures.saturating_sub(1).min(20);
    let d = t
        .backoff_base
        .saturating_mul(1u32 << exp)
        .min(t.backoff_cap);
    let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    let half = ms / 2;
    let span = ms.saturating_sub(half).saturating_add(1);
    Duration::from_millis(half.saturating_add(jitter % span))
}

fn jitter() -> u64 {
    let mut b = [0u8; 8];
    // a failed fill leaves no jitter, never no backoff
    let _ = SystemRandom::new().fill(&mut b);
    u64::from_le_bytes(b)
}

/// HELLO key 14: one value per agent process (the field is "any value"; no kernel boot ID is read in C1b).
fn process_instance() -> [u8; 16] {
    static ID: OnceLock<[u8; 16]> = OnceLock::new();
    *ID.get_or_init(|| {
        let mut b = [0u8; 16];
        let _ = SystemRandom::new().fill(&mut b);
        b
    })
}

/// Whether the card's session is up (R-C8), and why the last one ended, shared by the channel task and the view.
#[derive(Debug, Default)]
pub(crate) struct ChannelState {
    connected: AtomicBool,
    last_close: Mutex<Option<Close>>,
}

impl ChannelState {
    pub(crate) fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    fn set(&self, up: bool) {
        self.connected.store(up, Ordering::SeqCst);
    }

    /// Why the last session or attempt ended (`None` before the first ended).
    #[cfg(test)]
    pub(crate) fn last_close(&self) -> Option<Close> {
        *self
            .last_close
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn closed(&self, c: Close) {
        *self
            .last_close
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(c);
    }
}

/// What the channel dials with: a snapshot of the active `0x8021` (keys 1-9, 13) and the node. No secret: the chain is
/// public, `MK` stays in the key store.
#[derive(Clone, Debug)]
pub(crate) struct ChannelTarget {
    pub(crate) binding_id: ConsoleBindingId,
    pub(crate) node_id: NodeId,
    /// Key 5.
    pub(crate) console_id: ConsoleId,
    /// Key 2.
    pub(crate) console_url: String,
    /// Keys 3 and 4.
    pub(crate) pin: ConsolePin,
    /// Key 6.
    pub(crate) g: NonZeroU64,
    /// Key 7.
    pub(crate) credential_generation: NonZeroU64,
    /// Key 13.
    pub(crate) delegation_revision: u64,
    /// Key 8.
    pub(crate) key_epoch: u64,
    /// Key 9: `[leaf, CA]` DER.
    pub(crate) chain: Vec<CertificateDer<'static>>,
    /// The journal's last seq when the channel started.
    pub(crate) journal_high_seq: u64,
}

/// Why a session (or an attempt) ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Close {
    /// The binding cannot be dialled (its URL, credential or key store).
    Config,
    /// No TCP connection.
    Connect,
    /// The TLS handshake was refused (the G3 code: a pin mismatch is `ID_CERT_CHAIN_INVALID`) or failed.
    Tls(ErrorCode),
    /// No h2 session, or no response to the POST.
    H2,
    /// A status other than `200` with the channel content type.
    Refused(u16),
    /// The console ended its body, reset the stream or lost the connection.
    Ended,
    /// No frame from the console for 3 × the heartbeat (or no HELLO_ACK in the handshake time).
    Silent,
    /// The console's `GOAWAY` and its reason.
    GoAway(u32),
    /// The console's `SESSION_ERROR` and its code.
    SessionError(u32),
    /// The card closed with `SESSION_ERROR(code)`.
    Sent(ErrorCode),
    /// The console stopped reading past [`OUTGOING_LIMIT`].
    Backpressure,
}

impl Close {
    fn cause(self) -> &'static str {
        match self {
            Close::Config => "config",
            Close::Connect => "connect",
            Close::Tls(_) => "tls",
            Close::H2 => "h2",
            Close::Refused(_) => "refused",
            Close::Ended => "ended",
            Close::Silent => "silent",
            Close::GoAway(_) => "goaway",
            Close::SessionError(_) => "session_error",
            Close::Sent(_) => "card_session_error",
            Close::Backpressure => "backpressure",
        }
    }

    /// The code or status the close carries (0 for none).
    fn code(self) -> u32 {
        match self {
            Close::Tls(c) | Close::Sent(c) => c.get(),
            Close::Refused(s) => u32::from(s),
            Close::GoAway(c) | Close::SessionError(c) => c,
            _ => 0,
        }
    }
}

/// The R-C6 checks of a HELLO_ACK against the binding, in order.
///
/// # Errors
/// The code of the `SESSION_ERROR` the card sends before it closes.
pub(crate) fn check_ack(ack: &HelloAck, t: &ChannelTarget) -> Result<(), ErrorCode> {
    // SEAM-23 INV-CON-41: a required feature this card does not implement is refused, never stripped
    if !ack.unknown_required(SUPPORTED).is_empty() {
        return Err(err::ERR_UNKNOWN_REQUIRED_CAPABILITY);
    }
    // SEAM-23 INV-CON-03: R-C6, the console that answers is the binding's (key 5)
    if ack.console_id != t.console_id {
        return Err(con::CON_WRONG_CONSOLE);
    }
    // R-C6: the binding generation echo is the binding's key 6
    if ack.binding_generation != t.g {
        return Err(con::CON_BINDING_STALE);
    }
    Ok(())
}

/// The card's HELLO (§3.10.1). Keys 12-20 report what C1b knows: production mode, development epoch 1, no loaded-core
/// digest or capabilities digest yet (the slices that report them fill them).
fn hello(t: &ChannelTarget) -> Hello {
    Hello {
        proto_minor: PROTO_MINOR,
        features_required: FeatureSet::EMPTY,
        features_supported: SUPPORTED,
        node_id: t.node_id,
        binding_id: t.binding_id,
        console_id: t.console_id,
        binding_generation: t.g,
        credential_generation: t.credential_generation,
        delegation_revision: t.delegation_revision,
        key_epoch: t.key_epoch,
        mode: ModeCode::Production,
        development_epoch: NonZeroU64::MIN,
        process: ProcessInstance {
            boot_id: process_instance(),
            start_counter: 1,
        },
        loaded_core: ArtifactDigest::from_cbe([0; 32]),
        core_generation: 0,
        journal_high_seq: t.journal_high_seq,
        capabilities_digest: [0; 32],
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

/// The channel task: sessions until aborted, with the R-C7 backoff between them.
pub(crate) async fn run(
    t: ChannelTarget,
    keys: Keys,
    timing: ChannelTiming,
    state: Arc<ChannelState>,
) {
    let mut failures: u32 = 0;
    loop {
        let close = attempt(&t, &keys, &state).await;
        let was_up = state.is_connected();
        state.set(false);
        state.closed(close);
        tracing::warn!(
            binding_generation = t.g.get(),
            cause = close.cause(),
            code = close.code(),
            "nvcc/1 channel closed"
        );
        if was_up {
            failures = 0;
        }
        failures = failures.saturating_add(1);
        tokio::time::sleep(backoff(timing, failures, jitter())).await;
    }
}

/// One connection: TCP, TLS (R-C9), h2, the POST and the session.
async fn attempt(t: &ChannelTarget, keys: &Keys, state: &ChannelState) -> Close {
    let Some(origin) = Origin::of(&t.console_url) else {
        return Close::Config;
    };
    // SEAM-13 INV-ID-14: the TLS signature is the key store's; MK never leaves it
    let Ok(signer) = KeyStoreTlsKey::new(Arc::clone(keys), MK_KEY_NAME) else {
        return Close::Config;
    };
    let Ok(cfg) = console_channel_client_config(t.pin.clone(), t.chain.clone(), Arc::new(signer))
    else {
        return Close::Config;
    };
    let Ok(name) = ServerName::try_from(t.pin.identity.clone()) else {
        return Close::Config;
    };
    let connect = TcpStream::connect((origin.host.as_str(), origin.port));
    let Ok(Ok(tcp)) = tokio::time::timeout(CONNECT_TIMEOUT, connect).await else {
        return Close::Connect;
    };
    // SEAM-23 INV-CON-13: the console is authenticated by the binding's pin before any request byte
    let tls = match tokio::time::timeout(
        CONNECT_TIMEOUT,
        TlsConnector::from(Arc::new(cfg)).connect(name, tcp),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Close::Tls(console_contact::handshake_refusal(&e)),
        Err(_) => return Close::Tls(err::ERR_DEPENDENCY_UNAVAILABLE),
    };
    if tls.get_ref().1.alpn_protocol() != Some(CONSOLE_CHANNEL_ALPN) {
        return Close::H2;
    }
    let mut builder = h2::client::Builder::new();
    builder.max_header_list_size(MAX_HEADER_LIST);
    let Ok(Ok((client, mut conn))) =
        tokio::time::timeout(CONNECT_TIMEOUT, builder.handshake::<_, Bytes>(tls)).await
    else {
        return Close::H2;
    };
    let close = tokio::select! {
        _ = &mut conn => return Close::Ended,
        c = exchange(client, t, &origin, state) => c,
    };
    // the session's handles are gone: let a last SESSION_ERROR leave, bounded
    let _ = tokio::time::timeout(FLUSH, &mut conn).await;
    close
}

/// The POST, then HELLO / HELLO_ACK and the session loop.
async fn exchange(
    client: h2::client::SendRequest<Bytes>,
    t: &ChannelTarget,
    origin: &Origin,
    state: &ChannelState,
) -> Close {
    let Ok(mut client) = client.ready().await else {
        return Close::H2;
    };
    let uri = format!(
        "https://{}{REGISTERED_DEVICES_PATH}/{}{CHANNEL_SUFFIX}",
        console_contact::host_header(origin),
        t.node_id.to_text()
    );
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header(http::header::CONTENT_TYPE, CHANNEL_CONTENT_TYPE)
        .header(BINDING_GENERATION_HEADER, t.g.get().to_string())
        .header(
            CREDENTIAL_GENERATION_HEADER,
            t.credential_generation.get().to_string(),
        )
        .body(());
    let Ok(req) = req else {
        return Close::Config;
    };
    let Ok((resp, send)) = client.send_request(req, false) else {
        return Close::H2;
    };
    let handshake = Duration::from_millis(u64::from(ChannelLimits::DEFAULT.handshake_ms));
    let Ok(Ok(resp)) = tokio::time::timeout(handshake, resp).await else {
        return Close::H2;
    };
    let status = resp.status().as_u16();
    let typed = resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        == Some(CHANNEL_CONTENT_TYPE);
    if status != 200 || !typed {
        return Close::Refused(status);
    }
    let mut s = Session {
        send,
        recv: resp.into_body(),
        buf: Vec::new(),
        unsent: 0,
    };
    s.run(t, state, handshake).await
}

/// Why the frame reader stopped.
enum Fault {
    /// Close without a reply (bad magic, a broken h2 stream).
    Silent,
    /// `SESSION_ERROR(code)`, then close.
    Error(ErrorCode),
}

impl From<FrameError> for Fault {
    fn from(e: FrameError) -> Self {
        match e {
            FrameError::BadMagic => Fault::Silent,
            FrameError::BadVersion(_) => Fault::Error(con::CON_PROTOCOL_VERSION),
            FrameError::BodyTooLarge { .. } => Fault::Error(err::ERR_LIMIT_EXCEEDED),
            _ => Fault::Error(err::ERR_MALFORMED_MESSAGE),
        }
    }
}

/// One frame's bytes on stream 0.
fn frame(frame_type: FrameType, flags: u16, body: &[u8]) -> Option<Bytes> {
    let header = FrameHeader {
        frame_type,
        flags,
        stream_id: 0,
        body_len: u32::try_from(body.len()).ok()?,
    };
    let mut out = header.to_bytes().to_vec();
    out.extend_from_slice(body);
    Some(Bytes::from(out))
}

/// The open channel: the request body the card writes, the response body it reads.
struct Session {
    send: SendStream<Bytes>,
    recv: RecvStream,
    /// Received bytes not yet a whole frame (kept across awaits: [`Session::next`] is cancel-safe).
    buf: Vec<u8>,
    /// Bytes handed to h2 beyond the stream's send capacity since the window was last open.
    unsent: usize,
}

impl Session {
    /// Queues one frame, never more than [`OUTGOING_LIMIT`] past the send capacity.
    fn send_frame(&mut self, frame_type: FrameType, flags: u16, body: &[u8]) -> Result<(), Close> {
        let Some(f) = frame(frame_type, flags, body) else {
            return Err(Close::Config);
        };
        let len = f.len();
        self.send.reserve_capacity(len);
        if self.send.capacity() >= len {
            self.unsent = 0;
        } else {
            self.unsent = self.unsent.saturating_add(len);
            if self.unsent > OUTGOING_LIMIT {
                self.send.send_reset(h2::Reason::CANCEL);
                return Err(Close::Backpressure);
            }
        }
        self.send
            .send_data(f, flags & FLAG_END_STREAM != 0)
            .map_err(|_| Close::Ended)
    }

    /// Sends `SESSION_ERROR(code)` and ends the request body (§3.9.2: the sender closes).
    fn error(&mut self, code: ErrorCode) -> Close {
        let body = registry::lookup(code).and_then(|entry| {
            SessionError {
                status: StatusFields {
                    code: code.get(),
                    kind: u32::from(entry.kind().to_wire()),
                    retry: u32::from(entry.retry().to_wire()),
                    effect: u32::from(entry.effect().to_wire()),
                },
                detail: entry.name().to_owned(),
            }
            .encode()
            .ok()
        });
        match body {
            Some(b) => {
                let _ = self.send_frame(FrameType::SessionError, FLAG_END_STREAM, &b);
            }
            None => self.send.send_reset(h2::Reason::INTERNAL_ERROR),
        }
        Close::Sent(code)
    }

    /// The next frame, or `None` when the console ended its body. Every header is checked before its body is waited
    /// for (SEAM-23 INV-CON-41), and the buffer never holds more than twice one header and `max_body` bytes.
    async fn next(&mut self, max_body: u32) -> Result<Option<(FrameHeader, Vec<u8>)>, Fault> {
        loop {
            if let Some(head) = self.buf.get(..HEADER_LEN) {
                let mut h = [0u8; HEADER_LEN];
                h.copy_from_slice(head);
                let header = FrameHeader::decode(&h, max_body)?;
                // SEAM-23 INV-CON-41: direction and stream placement before the body is used
                check_stream(header.frame_type, header.stream_id, Side::Console)
                    .map_err(|_| Fault::Error(err::ERR_MALFORMED_MESSAGE))?;
                let len = usize::try_from(header.body_len).map_err(|_| Fault::Silent)?;
                let end = HEADER_LEN.saturating_add(len);
                if self.buf.len() >= end {
                    let body = self.buf.get(HEADER_LEN..end).unwrap_or_default().to_vec();
                    self.buf.drain(..end);
                    return Ok(Some((header, body)));
                }
            }
            let cap = HEADER_LEN.saturating_add(usize::try_from(max_body).unwrap_or(usize::MAX));
            match self.recv.data().await {
                None => return Ok(None),
                Some(Err(_)) => return Err(Fault::Silent),
                Some(Ok(chunk)) => {
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    if self.buf.len().saturating_add(chunk.len()) > cap.saturating_mul(2) {
                        return Err(Fault::Error(err::ERR_LIMIT_EXCEEDED));
                    }
                    self.buf.extend_from_slice(&chunk);
                }
            }
        }
    }

    /// HELLO, the HELLO_ACK checks, then the R-C7 loop.
    async fn run(&mut self, t: &ChannelTarget, state: &ChannelState, handshake: Duration) -> Close {
        let Ok(body) = hello(t).encode() else {
            return Close::Config;
        };
        if let Err(c) = self.send_frame(FrameType::Hello, 0, &body) {
            return c;
        }
        let first = tokio::time::timeout(handshake, self.next(DEFAULT_MAX_FRAME_BODY)).await;
        let (header, body) = match first {
            Ok(Ok(Some(f))) => f,
            Ok(Ok(None) | Err(Fault::Silent)) => return Close::Ended,
            Ok(Err(Fault::Error(code))) => return self.error(code),
            Err(_) => return Close::Silent,
        };
        match header.frame_type {
            FrameType::HelloAck => {}
            FrameType::SessionError => return Close::SessionError(session_error_code(&body)),
            FrameType::GoAway => return Close::GoAway(goaway_reason(&body)),
            _ => return self.error(err::ERR_MALFORMED_MESSAGE),
        }
        let ack = match HelloAck::decode(&body) {
            Ok(a) => a,
            // SEAM-23 INV-CON-41: an unknown critical key is refused, never stripped
            Err(BodyError::UnknownCriticalKey(_)) => {
                return self.error(err::ERR_UNKNOWN_REQUIRED_CAPABILITY);
            }
            Err(_) => return self.error(err::ERR_MALFORMED_MESSAGE),
        };
        if let Err(code) = check_ack(&ack, t) {
            tracing::warn!(
                binding_generation = t.g.get(),
                code = code.name().unwrap_or("?"),
                "nvcc/1 HELLO_ACK refused"
            );
            return self.error(code);
        }
        state.set(true);
        tracing::info!(
            binding_generation = t.g.get(),
            session_id = %ack.session_id.to_text(),
            "nvcc/1 channel connected"
        );
        let hb = ack.heartbeat_ms.get().clamp(HEARTBEAT_MS.0, HEARTBEAT_MS.1);
        self.heartbeat(hb, ack.limits.max_frame_body).await
    }

    /// The session after HELLO_ACK: PING every `hb` ms, PONG every PING, dead after 3 × `hb` of silence.
    async fn heartbeat(&mut self, hb: u64, max_body: u32) -> Close {
        let period = Duration::from_millis(hb);
        let silence = Duration::from_millis(hb.saturating_mul(SILENCE_HEARTBEATS));
        let mut ping = tokio::time::interval_at(Instant::now() + period, period);
        let mut ping_seq: u64 = 0;
        let mut last_seen = Instant::now();
        loop {
            tokio::select! {
                _ = ping.tick() => {
                    let seq = ping_seq.to_be_bytes();
                    ping_seq = ping_seq.wrapping_add(1);
                    if let Err(c) = self.send_frame(FrameType::Ping, 0, &seq) {
                        return c;
                    }
                }
                // R-C7: a console silent for 3 x heartbeat is dead
                () = tokio::time::sleep_until(last_seen + silence) => {
                    self.send.send_reset(h2::Reason::CANCEL);
                    return Close::Silent;
                }
                f = self.next(max_body) => match f {
                    Ok(Some((header, body))) => {
                        last_seen = Instant::now();
                        match header.frame_type {
                            FrameType::Ping if body.len() == PING_BODY_LEN => {
                                if let Err(c) = self.send_frame(FrameType::Pong, 0, &body) {
                                    return c;
                                }
                            }
                            FrameType::Pong if body.len() == PING_BODY_LEN => {}
                            FrameType::Ping | FrameType::Pong | FrameType::HelloAck => {
                                return self.error(err::ERR_MALFORMED_MESSAGE);
                            }
                            FrameType::GoAway => return Close::GoAway(goaway_reason(&body)),
                            FrameType::SessionError => {
                                return Close::SessionError(session_error_code(&body));
                            }
                            // R-C3: C1b carries no REQUEST, RESPONSE, DATA, EVENT, CANCEL or WINDOW_UPDATE yet
                            _ => return self.error(err::ERR_UNSUPPORTED),
                        }
                    }
                    Ok(None) | Err(Fault::Silent) => return Close::Ended,
                    Err(Fault::Error(code)) => return self.error(code),
                },
            }
        }
    }
}

fn session_error_code(body: &[u8]) -> u32 {
    SessionError::decode(body).map_or(0, |e| e.status.code)
}

fn goaway_reason(body: &[u8]) -> u32 {
    GoAway::decode(body).map_or(0, |g| g.reason)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test module
    use nv_stx_console_proto::binding::ConsoleRole;
    use nv_stx_console_proto::hello::CredentialStatus;
    use nv_stx_types::id::ChannelSessionId;

    use super::*;

    fn target() -> ChannelTarget {
        ChannelTarget {
            binding_id: ConsoleBindingId::from_bytes([0x41; 16]).unwrap(),
            node_id: NodeId::from_bytes([0x42; 16]).unwrap(),
            console_id: ConsoleId::from_bytes([0x43; 16]).unwrap(),
            console_url: "https://console.test:8443".to_owned(),
            pin: ConsolePin {
                anchor_sha256: [7; 32],
                spki_sha256: None,
                identity: "console.test".to_owned(),
            },
            g: NonZeroU64::new(4).unwrap(),
            credential_generation: NonZeroU64::MIN,
            delegation_revision: 1,
            key_epoch: 3,
            chain: Vec::new(),
            journal_high_seq: 9,
        }
    }

    fn ack(t: &ChannelTarget) -> HelloAck {
        HelloAck {
            proto_minor: 0,
            features_required: FeatureSet::EMPTY,
            console_id: t.console_id,
            console_role: ConsoleRole::Pdk,
            session_id: ChannelSessionId::from_bytes([0x44; 16]).unwrap(),
            binding_generation: t.g,
            credential_status: CredentialStatus::Ok,
            limits: ChannelLimits::DEFAULT,
            heartbeat_ms: NonZeroU64::new(30_000).unwrap(),
            renew_nonce: [5; 32],
            console_time_ms: 0,
            critical_keys: Vec::new(),
        }
    }

    /// R-C6, ALLOW and the three DENY halves: the binding's console and generation pass; another console ID is
    /// `CON_WRONG_CONSOLE`, another generation echo `CON_BINDING_STALE`, a required feature the card does not know
    /// `ERR_UNKNOWN_REQUIRED_CAPABILITY` (and a required `channel.core`, which it knows, passes).
    #[test]
    fn hello_ack_checks_console_generation_and_required_features() {
        let t = target();
        assert_eq!(check_ack(&ack(&t), &t), Ok(()));
        let mut a = ack(&t);
        a.features_required = FeatureSet::EMPTY.with(feature::CHANNEL_CORE);
        assert_eq!(check_ack(&a, &t), Ok(()));

        let mut a = ack(&t);
        a.console_id = ConsoleId::from_bytes([0x45; 16]).unwrap();
        assert_eq!(check_ack(&a, &t), Err(con::CON_WRONG_CONSOLE));
        let mut a = ack(&t);
        a.binding_generation = NonZeroU64::new(5).unwrap();
        assert_eq!(check_ack(&a, &t), Err(con::CON_BINDING_STALE));
        let mut a = ack(&t);
        a.features_required = FeatureSet::EMPTY.with(feature::CHANNEL_DEV);
        assert_eq!(check_ack(&a, &t), Err(err::ERR_UNKNOWN_REQUIRED_CAPABILITY));
    }

    /// The HELLO offers `channel.core` only, requires nothing, and carries the binding's identity and generations; it
    /// encodes and decodes to itself.
    #[test]
    fn hello_offers_channel_core_and_carries_the_binding() {
        let t = target();
        let h = hello(&t);
        assert_eq!(h.features_supported, SUPPORTED);
        assert!(h.features_required.is_empty());
        assert_eq!(
            (h.node_id, h.binding_id, h.console_id),
            (t.node_id, t.binding_id, t.console_id)
        );
        assert_eq!(
            (h.binding_generation, h.credential_generation),
            (t.g, t.credential_generation)
        );
        assert_eq!(Hello::decode(&h.encode().unwrap()).unwrap(), h);
    }

    /// R-C7 backoff: 1 s doubling to 60 s in production, each wait jittered into [d/2, d].
    #[test]
    fn backoff_doubles_from_the_base_to_the_cap_with_jitter() {
        let p = ChannelTiming::PRODUCTION;
        assert_eq!(backoff(p, 1, 0), Duration::from_millis(500));
        assert_eq!(backoff(p, 1, 500), Duration::from_millis(1000));
        assert_eq!(backoff(p, 2, 1000), Duration::from_millis(2000));
        assert_eq!(backoff(p, 7, 30_000), Duration::from_secs(60));
        assert_eq!(backoff(p, u32::MAX, 30_000), Duration::from_secs(60));
        for j in [0, 1, 12_345, u64::MAX] {
            let d = backoff(p, 3, j);
            assert!(
                d >= Duration::from_secs(2) && d <= Duration::from_secs(4),
                "{d:?}"
            );
        }
    }
}
