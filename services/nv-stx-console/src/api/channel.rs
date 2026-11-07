//! The console end of the outbound `nvcc/1` channel (S1.9 C1b-1; SEAM-23 §3.8 OD-CON-02 default binding, §3.9,
//! §3.10; owner rulings R-C3, R-C4, R-C5, R-C7, R-C8 of 7 November 2026).
//!
//! - **Transport.** `console.api` offers ALPN `h2` beside `http/1.1`. A connection that negotiates `h2` serves exactly
//!   one route, `POST /v1/system/registered-devices/{device_id}/channel`; every other request on it is the concealed
//!   404 problem. HTTP/1.1 is unchanged ([`super::respond`]).
//! - **Client certificate.** Optional at the TLS layer ([`client_verifier`]: the card's management credential, verified
//!   by webpki against the device-management CA's subject and key, never its DER, since the CA certificate is
//!   re-issued per `serve`), REQUIRED by the channel route.
//! - **Checks before `200`** (R-C4), in order, nothing recorded on a refusal: the route (404); a client certificate
//!   (401); a full handshake, never a resumed one (401: no resumption across credential generations, §3.8 TLS row);
//!   the device's record and the card-side [`check_mgmt_credential`] of `[leaf, this console's CA]` over the record's
//!   `MK`, this console's identity, `{device_id}` and the record's binding generation (403 `ID_ROLE_MISMATCH`, or 409
//!   `CON_BINDING_STALE` for another binding generation in the SAN); the device not removed (409
//!   `CON_CREDENTIAL_REVOKED`); the content type (400); the two generation headers equal to the record (409). Every
//!   status is the code's own (`http_status_for`). Then `200` with the channel content type, headers flushed at once.
//! - **HELLO** (R-C5) from the request body: `node_id` the SAN's node, `console_id` this console (else
//!   `SESSION_ERROR(CON_WRONG_CONSOLE)`), the binding generation, credential generation and delegation revision the
//!   record's, the binding ID the one learned from the first accepted HELLO of this binding (else
//!   `CON_BINDING_STALE`); a required feature beyond `channel.core` is `ERR_UNKNOWN_REQUIRED_CAPABILITY` (R-C3).
//!   `HELLO_ACK` on the response body: a fresh `cn` session ID, a fresh 32-byte renew nonce, the heartbeat
//!   (30 000 ms by default, test-injectable), credential status 0.
//! - **Session.** `PING` / `PONG` (R-C7): the console pings every heartbeat and answers the card's pings; a card silent
//!   for 3 × heartbeat is dead and the session closes. A newer session of the same device supersedes the older one,
//!   which gets `GOAWAY(CON_SESSION_SUPERSEDED)` (§3.10 diagram, INV-CON-43). Any frame C1b does not carry (R-C3) is
//!   `SESSION_ERROR(ERR_UNSUPPORTED)`.
//! - **Credential renewal** (S1.9 C2b; SEAM-23 §3.6.1, §3.6.2, §3.9.2, §3.11; owner rulings RN-2, RN-4, RN-5, RN-6).
//!   After `HELLO_ACK` the card may send a REQUEST on a new even stream ID, strictly increasing, with a strictly
//!   increasing `seq`; an odd or reused stream ID, or an envelope or renew body that does not decode, is
//!   `SESSION_ERROR`, then close. [`renew`] runs RN-4's checks in order (name 403 `CON_ACTION_NOT_DELEGATED`, target
//!   403 `ID_ROLE_MISMATCH`, generations 409 `CON_BINDING_STALE`, the session's single-use nonce and the `MK`
//!   `pop_sig` over `renew_digest` 401 `ID_KEY_POSSESSION_FAILED`, a removed device 409 `CON_CREDENTIAL_REVOKED`),
//!   then issues generation + 1 and writes the credential, the previous generation, the previous leaf's SHA-256 and
//!   `notAfter` (held in `overlap_until_unix_ms`) and the `operation_key` in one store transaction; the RESPONSE goes
//!   on the same stream with END_STREAM. The same `operation_key` from the previous generation inside its window gets
//!   the stored chain again (RN-5). The previous generation is admitted (R-C4 header, R-C5 HELLO) only until the first
//!   session admitted with the current one, which clears it, or until the previous leaf's own `notAfter`, whichever
//!   comes first (RN-5/RN-6 as amended 8 November 2026; no `credential.overlap_s`).
//! - **Leaf pinning** (RN-9). At R-C4 the presented leaf's SHA-256 must equal the stored current leaf's
//!   (`credential_chain_der_hex[0]`), or the stored previous leaf's while the previous generation is admissible; the
//!   credential-generation header and HELLO key 9 (`credential_generation`) must name the generation of the leaf actually presented. Any
//!   mismatch is 409 `CON_BINDING_STALE` before `200`, nothing recorded.
//! - **View** (R-C8): the in-memory [`Channels`] table, never persisted, feeds `channel {state, session_id?,
//!   connected_at?}` in the registered-devices views.
//!
//! Logs name the device and the session, never key material, nonces or certificate bytes.

use std::collections::HashMap;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use bytes::Bytes;
use h2::server::SendResponse;
use h2::{RecvStream, SendStream};
use http::{Method, Request, Response, StatusCode};
use nv_stx_console_proto::binding::ConsoleRole;
use nv_stx_console_proto::cbor::BodyError;
use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelOp, ChannelRequest, ChannelResponse, RENEW_OP, RenewRequest,
    RenewResponse, is_renew_operation_key,
};
use nv_stx_console_proto::frame::{
    DEFAULT_MAX_FRAME_BODY, FLAG_END_STREAM, FrameError, FrameHeader, FrameType, HEADER_LEN, Side,
    check_stream,
};
use nv_stx_console_proto::hello::{
    ChannelLimits, CredentialStatus, DEFAULT_HEARTBEAT_MS, FeatureSet, Hello, HelloAck,
    PROTO_MINOR, feature,
};
use nv_stx_console_proto::session::{GoAway, PING_BODY_LEN, SessionError, StatusFields};
use nv_stx_errors::map::problem::http_status_for;
use nv_stx_errors::map::rpc::ErrorStatus;
use nv_stx_errors::{ErrorCode, auz, con, err, id, registry};
use nv_stx_identity::cert::{
    CredentialRefusal, check_mgmt_credential, renew_digest, renew_operation_key,
};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_types::id::{ChannelSessionId, ConsoleBindingId, NodeId};
use rustls::pki_types::CertificateDer;
use rustls::server::danger::ClientCertVerifier;
use serde::Serialize;
use tokio::sync::{Notify, OwnedSemaphorePermit, oneshot};
use tokio::time::Instant;

use super::{Console, REQUEST_DEADLINE, enroll, entropy, problem};
use crate::store::{Rec, RegisteredDevice, TxnError};

/// The §3.8 route suffix, content type and generation headers, shared with the card end (S1.9 C1b-2).
pub(crate) use nv_stx_console_proto::session::{
    BINDING_GENERATION_HEADER, CHANNEL_CONTENT_TYPE, CHANNEL_SUFFIX, CREDENTIAL_GENERATION_HEADER,
};
/// Concurrent h2 streams per connection: one channel stream and a few refused requests.
pub(crate) const H2_MAX_STREAMS: u32 = 4;
/// R-C7: a peer silent for this many heartbeats is dead.
pub(crate) const SILENCE_HEARTBEATS: u64 = 3;
/// R-C3: the only feature this console implements in C1b.
const SUPPORTED: FeatureSet = FeatureSet::EMPTY.with(feature::CHANNEL_CORE);
/// The registry states of a removed device and of one whose credential an administrator revoked (SEAM-23 §3.6.2,
/// §3.7.3; WP-D1-01 T5c): neither keeps or opens a channel, nor renews.
pub(crate) const REMOVED: &str = "removed";
pub(crate) const REVOKED: &str = "revoked";

/// Whether `d` may hold a channel at credential generation `cg`: not removed or revoked, and `cg` above the revoked
/// floor (§3.6.2: HELLO with any generation ≤ revoked is refused).
fn not_revoked(d: &RegisteredDevice, cg: u64) -> bool {
    d.state != REMOVED && d.state != REVOKED && cg > d.revoked_credential_floor
}

/// Why the console ends a live session from outside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ended {
    /// A newer session of the device took over (INV-CON-43): `GOAWAY(CON_SESSION_SUPERSEDED)`.
    Superseded,
    /// An administrator revoked or removed the device (§3.6.2): `SESSION_ERROR(CON_CREDENTIAL_REVOKED)`.
    Revoked,
}

/// The verifier of `console.api`'s OPTIONAL client certificate: webpki under the device-management CA certificate
/// `ca` as the one trust anchor. An anchor is a subject and a key, so a card's stored `[leaf, CA]` chain verifies even
/// though `serve` re-issues the CA certificate each start (R-C4); a certificate under any other key fails the
/// handshake. No certificate is accepted at this layer; the channel route requires one.
///
/// # Errors
/// The reason, when `ca` is not a usable trust anchor or rustls refuses the verifier.
pub(crate) fn client_verifier(
    ca: &CertificateDer<'static>,
) -> Result<Arc<dyn ClientCertVerifier>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(ca.clone())
        .map_err(|_| "the device-management CA certificate is not a trust anchor".to_owned())?;
    // SEAM-01 INV-WS-52: the aws-lc-rs provider, never the process default
    rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .allow_unauthenticated()
    .build()
    .map_err(|_| "the client-certificate verifier was refused".to_owned())
}

/// One live session in the table.
struct Live {
    session_id: ChannelSessionId,
    connected_unix_ms: u64,
    supersede: Option<oneshot::Sender<Ended>>,
}

/// The in-memory session table (R-C8; never persisted in C1b) and the heartbeat. At most one live session per device
/// (SEAM-23 INV-CON-43): opening one supersedes the older.
pub(crate) struct Channels {
    heartbeat_ms: AtomicU64,
    admit_ms: AtomicU64,
    live: Mutex<HashMap<String, Live>>,
}

/// A connection's admission state. Until one of its streams is admitted (R-C4 passed, 200 sent) the connection holds
/// one of `console.api`'s connection permits and lives at most the admission deadline, so idle or refused
/// unauthenticated connections cannot hold the listener's capacity. An admitted session returns the permit: sessions
/// are bounded by the registered devices, one live session each (SEAM-23 INV-CON-43), and never starve the
/// administrators' HTTP/1.1 connections.
struct Admission {
    admitted: AtomicBool,
    permit: Mutex<Option<OwnedSemaphorePermit>>,
}

impl Admission {
    fn admit(&self) {
        self.admitted.store(true, Ordering::SeqCst);
        let permit = self
            .permit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        drop(permit);
    }

    fn is_admitted(&self) -> bool {
        self.admitted.load(Ordering::SeqCst)
    }
}

/// The `channel` member of a registered-devices view (R-C8).
#[derive(Debug, Serialize)]
pub(crate) struct ChannelView {
    pub(crate) state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) connected_at: Option<Rfc3339Millis>,
}

impl Channels {
    pub(crate) fn new() -> Self {
        Self {
            heartbeat_ms: AtomicU64::new(DEFAULT_HEARTBEAT_MS),
            admit_ms: AtomicU64::new(
                u64::try_from(REQUEST_DEADLINE.as_millis()).unwrap_or(u64::MAX),
            ),
            live: Mutex::new(HashMap::new()),
        }
    }

    /// How long an h2 connection may live before one of its streams is admitted ([`REQUEST_DEADLINE`]). Tests inject
    /// a short one.
    #[cfg(test)]
    pub(crate) fn set_admit_ms(&self, ms: u64) {
        self.admit_ms.store(ms.max(1), Ordering::Relaxed);
    }

    fn admit_deadline(&self) -> Duration {
        Duration::from_millis(self.admit_ms.load(Ordering::Relaxed).max(1))
    }

    /// The heartbeat a new session gets (R-C5 default 30 000 ms). Tests inject a short one.
    #[cfg(test)]
    pub(crate) fn set_heartbeat_ms(&self, ms: u64) {
        self.heartbeat_ms.store(ms.max(1), Ordering::Relaxed);
    }

    fn heartbeat_ms(&self) -> u64 {
        self.heartbeat_ms.load(Ordering::Relaxed).max(1)
    }

    fn table(&self) -> MutexGuard<'_, HashMap<String, Live>> {
        // a panic while holding the lock leaves a consistent map (every write is one insert or remove)
        self.live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Registers `session_id` as `node`'s live session and supersedes the older one; the receiver fires when a newer
    /// session supersedes this one.
    fn open(
        &self,
        node: &str,
        session_id: ChannelSessionId,
        connected_unix_ms: u64,
    ) -> oneshot::Receiver<Ended> {
        let (tx, rx) = oneshot::channel();
        let older = self.table().insert(
            node.to_owned(),
            Live {
                session_id,
                connected_unix_ms,
                supersede: Some(tx),
            },
        );
        // SEAM-23 INV-CON-43: at most one session per device; the older one is told to go away
        if let Some(mut older) = older
            && let Some(tx) = older.supersede.take()
        {
            let _ = tx.send(Ended::Superseded);
        }
        rx
    }

    /// Ends `node`'s live session, if any, with `SESSION_ERROR(CON_CREDENTIAL_REVOKED)` (§3.6.2). Called after the
    /// revocation or removal is durable.
    pub(crate) fn revoke(&self, node: &str) {
        if let Some(mut live) = self.table().remove(node)
            && let Some(tx) = live.supersede.take()
        {
            let _ = tx.send(Ended::Revoked);
        }
    }

    /// Removes `node`'s entry if it is still `session_id`'s (a superseded session never removes its successor).
    fn close(&self, node: &str, session_id: &ChannelSessionId) {
        let mut t = self.table();
        if t.get(node).is_some_and(|l| l.session_id == *session_id) {
            t.remove(node);
        }
    }

    /// The R-C8 view of `node`.
    pub(crate) fn view(&self, node: &str) -> ChannelView {
        match self.table().get(node) {
            Some(l) => ChannelView {
                state: "connected",
                session_id: Some(l.session_id.to_text()),
                connected_at: Rfc3339Millis::from_unix_millis(l.connected_unix_ms),
            },
            None => ChannelView {
                state: "disconnected",
                session_id: None,
                connected_at: None,
            },
        }
    }
}

/// What the TLS layer established for the connection.
struct Peer {
    chain: Option<Vec<CertificateDer<'static>>>,
    resumed: bool,
}

/// Serves one `h2` connection of `console.api` until its channel session ends or the client goes away. `permit` is
/// the connection's `console.api` permit and `accepted` when it was accepted: with no admitted stream by the
/// admission deadline, or after a refusal before any admission, the connection is closed ([`Admission`]).
pub(crate) async fn serve_connection(
    tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    console: Arc<Console>,
    permit: OwnedSemaphorePermit,
    accepted: Instant,
) {
    let deadline = accepted + console.channels.admit_deadline();
    let admission = Arc::new(Admission {
        admitted: AtomicBool::new(false),
        permit: Mutex::new(Some(permit)),
    });
    let (_, conn) = tls.get_ref();
    let peer = Arc::new(Peer {
        chain: conn
            .peer_certificates()
            .map(|c| c.iter().map(|d| d.clone().into_owned()).collect()),
        resumed: conn.handshake_kind() == Some(rustls::HandshakeKind::Resumed),
    });
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(H2_MAX_STREAMS);
    let Ok(Ok(mut h2c)) =
        tokio::time::timeout_at(deadline, builder.handshake::<_, Bytes>(tls)).await
    else {
        return;
    };
    let done = Arc::new(Notify::new());
    loop {
        tokio::select! {
            next = h2c.accept() => match next {
                Some(Ok((req, respond))) => {
                    tokio::spawn(stream(
                        req,
                        respond,
                        Arc::clone(&peer),
                        Arc::clone(&console),
                        Arc::clone(&done),
                        Arc::clone(&admission),
                    ));
                }
                _ => return,
            },
            () = done.notified() => break,
            // no stream admitted by the deadline: closed (an idle or slow client never keeps the permit)
            () = tokio::time::sleep_until(deadline), if !admission.is_admitted() => {
                if !admission.is_admitted() {
                    return;
                }
            }
        }
    }
    // the session ended: its last frame is queued with END_STREAM; let it go out, then close the connection
    h2c.graceful_shutdown();
    let _ = tokio::time::timeout(REQUEST_DEADLINE, async {
        while let Some(Ok((_, mut respond))) = h2c.accept().await {
            respond.send_reset(h2::Reason::REFUSED_STREAM);
        }
    })
    .await;
}

/// The device a request on the channel route is for: its `{device_id}`, or `None` for any other request.
fn channel_device<B>(req: &Request<B>) -> Option<&str> {
    if req.method() != Method::POST || req.uri().query().is_some() {
        return None;
    }
    req.uri()
        .path()
        .strip_prefix(enroll::REGISTERED_DEVICES_PATH)?
        .strip_prefix('/')?
        .strip_suffix(CHANNEL_SUFFIX)
        .filter(|d| !d.is_empty() && !d.contains('/'))
}

async fn stream(
    req: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    peer: Arc<Peer>,
    console: Arc<Console>,
    done: Arc<Notify>,
    admission: Arc<Admission>,
) {
    let admitted = match admit(&req, &peer, &console) {
        Ok(a) => a,
        Err(code) => {
            refuse(&mut respond, code);
            // a refusal before any admission ends the connection (its answer goes out first)
            if !admission.is_admitted() {
                done.notify_one();
            }
            return;
        }
    };
    let ok = Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, CHANNEL_CONTENT_TYPE)
        .header(http::header::CACHE_CONTROL, "no-store")
        .body(());
    let Ok(ok) = ok else {
        return;
    };
    // §3.8: 200 with the channel content type, headers flushed at once (END_STREAM stays open)
    let Ok(send) = respond.send_response(ok, false) else {
        return;
    };
    admission.admit();
    session(req.into_body(), send, &admitted, &console).await;
    done.notify_one();
}

/// A problem answer on an h2 stream: the same SEAM-20 problem document as HTTP/1.1, its status the code's own
/// (`http_status_for`: the problem document refuses any other).
fn refuse(respond: &mut SendResponse<Bytes>, code: ErrorCode) {
    let Some((status, body)) = problem(code, None) else {
        tracing::warn!(f.code = code.get(), "nvcc/1 refusal could not be rendered");
        respond.send_reset(h2::Reason::INTERNAL_ERROR);
        return;
    };
    let head = Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/problem+json")
        .header(http::header::CACHE_CONTROL, "no-store")
        .body(());
    let Ok(head) = head else {
        respond.send_reset(h2::Reason::INTERNAL_ERROR);
        return;
    };
    if let Ok(mut send) = respond.send_response(head, false) {
        let _ = send.send_data(Bytes::from(body), true);
    }
}

/// A request the channel route accepted (R-C4).
struct Admitted {
    node: NodeId,
    record: RegisteredDevice,
    /// The credential generation of the leaf the card presented (RN-9): the record's current one, or its previous one
    /// inside the previous generation's window.
    credential_generation: u64,
}

/// The R-C4 checks before `200`, in the module doc's order. Nothing is written on any outcome.
fn admit<B>(req: &Request<B>, peer: &Peer, console: &Console) -> Result<Admitted, ErrorCode> {
    // SEAM-20 INV-ERR-06: h2 serves only the channel route; anything else is the concealed not_found (404)
    let Some(device) = channel_device(req) else {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    };
    // SEAM-23 INV-CON-13: the channel requires the card's management credential, optional at the TLS layer (401)
    let Some(leaf) = peer.chain.as_ref().and_then(|c| c.first()) else {
        return Err(id::ID_CERT_CHAIN_INVALID);
    };
    // SEAM-23 INV-CON-13: no resumption across credential generations; a resumed session was not verified now (401)
    if peer.resumed {
        return Err(id::ID_CERT_CHAIN_INVALID);
    }
    // an identity that is not this device's registered credential (403, SEAM-13 §3.13.1's "anything else")
    let forbidden = id::ID_ROLE_MISMATCH;
    let node = NodeId::parse_text(device).map_err(|_| forbidden)?;
    let record = console
        .store
        .read(|e| e.device(device).cloned())
        .map_err(|_| auz::AUZ_DEPENDENCY_UNAVAILABLE)?
        .ok_or(forbidden)?;
    let mk = enroll::unhex(&record.mk_spki_hex).ok_or(forbidden)?;
    let now_s = console.wall_ms() / 1000;
    // SEAM-23 INV-CON-03: the leaf is this console's credential for this node, binding generation and MK, under this
    // console's device-management CA (its current certificate, never the CA certificate the card presented)
    let anchored = [leaf.clone(), console.issuer.ca_cert().clone()];
    check_mgmt_credential(
        &anchored,
        &mk,
        &console.name.identity,
        &node,
        record.binding_generation,
        now_s,
    )
    .map_err(|r| match r {
        // another binding generation in the SAN (409)
        CredentialRefusal::BindingGeneration => con::CON_BINDING_STALE,
        _ => forbidden,
    })?;
    // §3.8 "device not Removed", §3.6.2: a removed or revoked device keeps no channel (CON_CREDENTIAL_REVOKED is
    // Fenced: 409); the generation is checked against the floor below, once it is known
    if record.state == REMOVED || record.state == REVOKED {
        return Err(con::CON_CREDENTIAL_REVOKED);
    }
    let header = |name: &str| req.headers().get(name).and_then(|v| v.to_str().ok());
    if header(http::header::CONTENT_TYPE.as_str()) != Some(CHANNEL_CONTENT_TYPE) {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let generation = |name: &str| -> Result<u64, ErrorCode> {
        header(name)
            .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or(err::ERR_MALFORMED_MESSAGE)
    };
    let bg = generation(BINDING_GENERATION_HEADER)?;
    let cg = generation(CREDENTIAL_GENERATION_HEADER)?;
    // §3.8: the generation headers are redundant with HELLO; a mismatch is 409 before streaming. SEAM-23 INV-CON-16
    // (RN-9): the presented leaf is pinned to the stored current or previous leaf, and the credential-generation
    // header names the generation of that leaf, never merely one the record admits
    if bg != record.binding_generation
        || presented_leaf_generation(&record, leaf, console.wall_ms()) != Some(cg)
    {
        return Err(con::CON_BINDING_STALE);
    }
    if !not_revoked(&record, cg) {
        return Err(con::CON_CREDENTIAL_REVOKED);
    }
    Ok(Admitted {
        node,
        record,
        credential_generation: cg,
    })
}

/// SHA-256 of `der`, lower-case hex.
fn sha256_hex(der: &[u8]) -> String {
    enroll::hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der).as_ref())
}

/// RN-9: the credential generation of the presented `leaf`: the record's current generation when SHA-256(leaf) equals
/// the SHA-256 of the stored current leaf (`credential_chain_der_hex[0]`); the previous generation when it equals the
/// stored previous leaf's SHA-256 while that generation is admissible; else none.
fn presented_leaf_generation(
    d: &RegisteredDevice,
    leaf: &CertificateDer<'_>,
    now_ms: u64,
) -> Option<u64> {
    let presented = sha256_hex(leaf.as_ref());
    let current = d
        .credential_chain_der_hex
        .first()
        .and_then(|h| enroll::unhex(h))
        .map(|der| sha256_hex(&der));
    if current.as_deref() == Some(presented.as_str()) {
        return Some(d.credential_generation);
    }
    let previous = d.previous_credential_generation?;
    (d.previous_leaf_sha256_hex.as_deref() == Some(presented.as_str())
        && credential_generation_admissible(d, previous, now_ms))
    .then_some(previous)
}

/// RN-5/RN-6 (amended 8 November 2026): the record's current credential generation, or the previous one while
/// `now_ms < overlap_until_unix_ms`, which holds the previous leaf's own `notAfter` (the first session admitted with the
/// current generation clears the previous one, [`pin_binding`]).
fn credential_generation_admissible(d: &RegisteredDevice, cg: u64, now_ms: u64) -> bool {
    // SEAM-23 INV-CON-16: an older generation is admitted only inside its window, never after it
    cg == d.credential_generation
        || (d.previous_credential_generation == Some(cg)
            && d.overlap_until_unix_ms.is_some_and(|t| now_ms < t))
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

/// Reads `nvcc/1` frames from the request body. Cancel-safe: received bytes are kept in `buf` across awaits.
struct FrameReader {
    buf: Vec<u8>,
}

impl FrameReader {
    /// The next frame, or `None` when the card ended its body. Every header is checked before its body is waited for
    /// (SEAM-23 INV-CON-41), and the buffer never holds more than one header and `max_body` bytes past a frame.
    async fn next(
        &mut self,
        recv: &mut RecvStream,
        max_body: u32,
    ) -> Result<Option<(FrameHeader, Vec<u8>)>, Fault> {
        loop {
            if let Some(head) = self.buf.get(..HEADER_LEN) {
                let mut h = [0u8; HEADER_LEN];
                h.copy_from_slice(head);
                let header = FrameHeader::decode(&h, max_body)?;
                // SEAM-23 INV-CON-41: direction and stream placement before the body is used
                check_stream(header.frame_type, header.stream_id, Side::Card)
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
            match recv.data().await {
                None => return Ok(None),
                Some(Err(_)) => return Err(Fault::Silent),
                Some(Ok(chunk)) => {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                    if self.buf.len().saturating_add(chunk.len()) > cap.saturating_mul(2) {
                        return Err(Fault::Error(err::ERR_LIMIT_EXCEEDED));
                    }
                    self.buf.extend_from_slice(&chunk);
                }
            }
        }
    }
}

/// One session-stream frame's bytes: the header and `body`.
fn frame(frame_type: FrameType, flags: u16, body: &[u8]) -> Option<Bytes> {
    frame_on(frame_type, flags, 0, body)
}

/// One frame's bytes on `stream_id`.
fn frame_on(frame_type: FrameType, flags: u16, stream_id: u64, body: &[u8]) -> Option<Bytes> {
    let header = FrameHeader {
        frame_type,
        flags,
        stream_id,
        body_len: u32::try_from(body.len()).ok()?,
    };
    let mut out = header.to_bytes().to_vec();
    out.extend_from_slice(body);
    Some(Bytes::from(out))
}

/// Sends `SESSION_ERROR(code)` and ends the response body (§3.9.2: the sender closes).
fn session_error(send: &mut SendStream<Bytes>, code: ErrorCode) {
    let Some(entry) = registry::lookup(code) else {
        send.send_reset(h2::Reason::INTERNAL_ERROR);
        return;
    };
    let body = SessionError {
        status: StatusFields {
            code: code.get(),
            kind: u32::from(entry.kind().to_wire()),
            retry: u32::from(entry.retry().to_wire()),
            effect: u32::from(entry.effect().to_wire()),
        },
        detail: entry.name().to_owned(),
    }
    .encode();
    match body
        .ok()
        .and_then(|b| frame(FrameType::SessionError, FLAG_END_STREAM, &b))
    {
        Some(f) => {
            let _ = send.send_data(f, true);
        }
        None => send.send_reset(h2::Reason::INTERNAL_ERROR),
    }
}

/// The R-C5 HELLO checks against the admitted record; the binding ID is checked by [`pin_binding`].
fn check_hello(hello: &Hello, a: &Admitted, console: &Console) -> Result<(), ErrorCode> {
    // SEAM-23 INV-CON-41: a required feature this console does not implement is refused, never stripped
    if !hello.features_required.unknown_in(SUPPORTED).is_empty() {
        return Err(err::ERR_UNKNOWN_REQUIRED_CAPABILITY);
    }
    // SEAM-23 INV-CON-03: the HELLO's node is the certificate's, and it expects this console
    if hello.node_id != a.node || hello.console_id != console.store.identity().console_id {
        return Err(con::CON_WRONG_CONSOLE);
    }
    // R-C5 (§3.10.1 keys 8-10): the generation triple is the record's; SEAM-23 INV-CON-16 (RN-9): the credential
    // generation (key 9) is the presented leaf's, still admissible now
    if hello.binding_generation.get() != a.record.binding_generation
        || hello.credential_generation.get() != a.credential_generation
        || !credential_generation_admissible(&a.record, a.credential_generation, console.wall_ms())
        || hello.delegation_revision != a.record.delegation_revision
    {
        return Err(con::CON_BINDING_STALE);
    }
    Ok(())
}

/// The card's binding ID: equal to the one the record holds, or learned now (one durable write) when the record of this
/// binding generation has none. A different one is `CON_BINDING_STALE`. The credential generation is checked again
/// on the record read here (RN-6), and the first session at the current generation ends the previous generation's
/// overlap in the same write.
fn pin_binding(hello: &Hello, a: &Admitted, console: &Console) -> Result<(), ErrorCode> {
    let text = hello.binding_id.to_text();
    let cg = hello.credential_generation.get();
    let now_ms = console.wall_ms();
    let r = console.store.transact(|e| {
        let Some(d) = e.device(&a.record.node_id) else {
            return Err(con::CON_WRONG_CONSOLE);
        };
        if d.binding_generation != a.record.binding_generation {
            return Err(con::CON_BINDING_STALE);
        }
        // §3.6.2: an administrator may have revoked or removed the device since admission
        if !not_revoked(d, cg) {
            return Err(con::CON_CREDENTIAL_REVOKED);
        }
        // SEAM-23 INV-CON-16: a newer session may have ended the overlap since admission
        if !credential_generation_admissible(d, cg, now_ms) {
            return Err(con::CON_BINDING_STALE);
        }
        let mut next = d.clone();
        match &d.binding_id {
            Some(b) if *b == text => {}
            Some(_) => return Err(con::CON_BINDING_STALE),
            None => next.binding_id = Some(text.clone()),
        }
        // RN-6: the first session admitted with the current generation clears the previous one at once
        if cg == d.credential_generation && d.previous_credential_generation.is_some() {
            next.previous_credential_generation = None;
            next.previous_leaf_sha256_hex = None;
            next.overlap_until_unix_ms = None;
        }
        if next == *d {
            Ok((Vec::new(), ()))
        } else {
            Ok((vec![Rec::Device(next)], ()))
        }
    });
    match r {
        Ok(()) => Ok(()),
        Err(TxnError::Refused(code)) => Err(code),
        Err(TxnError::Store(_)) => Err(auz::AUZ_DEPENDENCY_UNAVAILABLE),
    }
}

/// HELLO, HELLO_ACK, then the session loop (R-C5, R-C7).
async fn session(
    mut recv: RecvStream,
    mut send: SendStream<Bytes>,
    a: &Admitted,
    console: &Console,
) {
    let mut reader = FrameReader { buf: Vec::new() };
    let handshake = Duration::from_millis(u64::from(ChannelLimits::DEFAULT.handshake_ms));
    let first =
        tokio::time::timeout(handshake, reader.next(&mut recv, DEFAULT_MAX_FRAME_BODY)).await;
    let (header, body) = match first {
        Ok(Ok(Some(f))) => f,
        Ok(Err(Fault::Error(code))) => return session_error(&mut send, code),
        _ => return,
    };
    if header.frame_type != FrameType::Hello {
        return session_error(&mut send, err::ERR_MALFORMED_MESSAGE);
    }
    let hello = match Hello::decode(&body) {
        Ok(h) => h,
        Err(BodyError::UnknownCriticalKey(_)) => {
            return session_error(&mut send, err::ERR_UNKNOWN_REQUIRED_CAPABILITY);
        }
        Err(_) => return session_error(&mut send, err::ERR_MALFORMED_MESSAGE),
    };
    if let Err(code) =
        check_hello(&hello, a, console).and_then(|()| pin_binding(&hello, a, console))
    {
        tracing::warn!(
            f.node_id = %a.record.node_id,
            f.code = registry::lookup(code).map_or("unregistered", |e| e.name()),
            "nvcc/1 HELLO refused"
        );
        return session_error(&mut send, code);
    }
    let mut nonce = [0u8; 32];
    let (Ok(session_id), Ok(())) = (
        ChannelSessionId::generate(&mut entropy()),
        SystemRandom::new().fill(&mut nonce),
    ) else {
        return session_error(&mut send, err::ERR_INTERNAL);
    };
    let hb = console.channels.heartbeat_ms();
    let limits = ChannelLimits::DEFAULT.negotiate(&hello.limits_offer);
    let ack = HelloAck {
        // the highest common minor: this console speaks minor PROTO_MINOR (0), which every card minor covers
        proto_minor: PROTO_MINOR,
        features_required: FeatureSet::EMPTY,
        console_id: console.store.identity().console_id,
        console_role: ConsoleRole::Pdk,
        session_id,
        binding_generation: hello.binding_generation,
        credential_status: CredentialStatus::Ok,
        limits,
        heartbeat_ms: NonZeroU64::new(hb).unwrap_or(NonZeroU64::MIN),
        renew_nonce: nonce,
        console_time_ms: console.wall_ms(),
        critical_keys: Vec::new(),
    };
    let Some(ack) = ack
        .encode()
        .ok()
        .and_then(|b| frame(FrameType::HelloAck, 0, &b))
    else {
        return session_error(&mut send, err::ERR_INTERNAL);
    };
    let node = a.record.node_id.as_str();
    let mut superseded = console.channels.open(node, session_id, console.wall_ms());
    // §3.6.2: a revoke is durable before it ends the table's session, so one that landed after pin_binding and before
    // this session was in the table is seen here; one that lands later finds the session in the table
    let cg = hello.credential_generation.get();
    if !matches!(
        console
            .store
            .read(|e| e.device(node).is_some_and(|d| not_revoked(d, cg))),
        Ok(true)
    ) {
        console.channels.close(node, &session_id);
        return session_error(&mut send, con::CON_CREDENTIAL_REVOKED);
    }
    tracing::info!(f.node_id = %node, f.session_id = %session_id.to_text(), "nvcc/1 session open");
    let mut st = RenewSession {
        node: a.node,
        session_id,
        binding_generation: hello.binding_generation.get(),
        credential_generation: hello.credential_generation.get(),
        key_epoch: hello.key_epoch,
        nonce: Some(nonce),
        last_stream: 0,
        last_seq: 0,
    };
    if send.send_data(ack, false).is_ok() {
        run(
            &mut reader,
            &mut recv,
            &mut send,
            &mut superseded,
            hb,
            limits.max_frame_body,
            &mut st,
            console,
        )
        .await;
    }
    console.channels.close(node, &session_id);
    tracing::info!(f.node_id = %node, f.session_id = %session_id.to_text(), "nvcc/1 session closed");
}

/// The session loop after HELLO_ACK.
#[allow(clippy::too_many_arguments)]
async fn run(
    reader: &mut FrameReader,
    recv: &mut RecvStream,
    send: &mut SendStream<Bytes>,
    superseded: &mut oneshot::Receiver<Ended>,
    hb: u64,
    max_body: u32,
    st: &mut RenewSession,
    console: &Console,
) {
    let period = Duration::from_millis(hb);
    let silence = Duration::from_millis(hb.saturating_mul(SILENCE_HEARTBEATS));
    let mut ping = tokio::time::interval_at(Instant::now() + period, period);
    let mut ping_seq: u64 = 0;
    let mut last_seen = Instant::now();
    loop {
        tokio::select! {
            ended = &mut *superseded => {
                // §3.6.2: an administrator revoked or removed the device
                if matches!(ended, Ok(Ended::Revoked)) {
                    tracing::info!(f.node_id = %st.node.to_text(), "nvcc/1 session ended: credential revoked");
                    return session_error(send, con::CON_CREDENTIAL_REVOKED);
                }
                // SEAM-23 INV-CON-43: a newer session of this device took over
                let body = GoAway {
                    last_accepted_stream: 0,
                    reason: con::CON_SESSION_SUPERSEDED.get(),
                    retry_after_ms: 0,
                }
                .encode();
                if let Some(f) = body.ok().and_then(|b| frame(FrameType::GoAway, FLAG_END_STREAM, &b)) {
                    let _ = send.send_data(f, true);
                }
                return;
            }
            _ = ping.tick() => {
                let Some(f) = frame(FrameType::Ping, 0, &ping_seq.to_be_bytes()) else { return };
                ping_seq = ping_seq.wrapping_add(1);
                if send.send_data(f, false).is_err() {
                    return;
                }
            }
            // R-C7: a card silent for 3 x heartbeat is dead
            () = tokio::time::sleep_until(last_seen + silence) => {
                tracing::warn!(f.silence_ms = hb.saturating_mul(SILENCE_HEARTBEATS), "nvcc/1 peer silent, closing");
                send.send_reset(h2::Reason::CANCEL);
                return;
            }
            f = reader.next(recv, max_body) => match f {
                Ok(Some((header, body))) => {
                    last_seen = Instant::now();
                    match header.frame_type {
                        FrameType::Ping if body.len() == PING_BODY_LEN => {
                            let Some(f) = frame(FrameType::Pong, 0, &body) else { return };
                            if send.send_data(f, false).is_err() {
                                return;
                            }
                        }
                        FrameType::Pong if body.len() == PING_BODY_LEN => {}
                        FrameType::Ping | FrameType::Pong | FrameType::Hello => {
                            return session_error(send, err::ERR_MALFORMED_MESSAGE);
                        }
                        // RN-2/RN-4: a card-originated request on a new even stream (the reader refused an odd one)
                        FrameType::Request => {
                            match on_request(st, header.stream_id, &body, console) {
                                Ok(resp) => {
                                    let Some(f) = resp
                                        .encode()
                                        .ok()
                                        .and_then(|b| frame_on(FrameType::Response, FLAG_END_STREAM, header.stream_id, &b))
                                    else {
                                        return session_error(send, err::ERR_INTERNAL);
                                    };
                                    if send.send_data(f, false).is_err() {
                                        return;
                                    }
                                }
                                Err(code) => return session_error(send, code),
                            }
                        }
                        // the card closes the session
                        FrameType::GoAway | FrameType::SessionError => {
                            let _ = send.send_data(Bytes::new(), true);
                            return;
                        }
                        // R-C3: C1b carries no REQUEST, RESPONSE, DATA, EVENT, CANCEL or WINDOW_UPDATE yet
                        _ => return session_error(send, err::ERR_UNSUPPORTED),
                    }
                }
                Ok(None) => {
                    let _ = send.send_data(Bytes::new(), true);
                    return;
                }
                Err(Fault::Error(code)) => return session_error(send, code),
                Err(Fault::Silent) => {
                    send.send_reset(h2::Reason::CANCEL);
                    return;
                }
            },
        }
    }
}

/// One session's state for card-originated requests (S1.9 C2b; owner rulings RN-2, RN-4): the session's node, ID and
/// HELLO generations, its `HELLO_ACK` renew nonce (single use: `None` once a renewal consumed it), and the last stream
/// ID and `seq` the card used.
pub(crate) struct RenewSession {
    node: NodeId,
    session_id: ChannelSessionId,
    binding_generation: u64,
    credential_generation: u64,
    key_epoch: u64,
    nonce: Option<[u8; 32]>,
    last_stream: u64,
    last_seq: u64,
}

/// Why a renewal was not answered with `200`.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// A protocol violation: `SESSION_ERROR(code)`, then close.
    Violation(ErrorCode),
    /// A RESPONSE with the code's own status and `error`, no body; the session goes on.
    Status(ErrorCode),
}

/// SEAM-20 `ErrorStatus` fields 1-4 of `code` (the registry's kind, retry class and effect). Fields 5-12 stay empty:
/// the channel-response codec refuses fields 8-12 (RN-1), and a refusal here carries no guard, hint or reconcile.
fn wire_status(code: ErrorCode) -> Option<(u16, ErrorStatus)> {
    let entry = registry::lookup(code)?;
    Some((
        http_status_for(entry),
        ErrorStatus {
            code: code.get(),
            kind: u32::from(entry.kind().to_wire()),
            retry: u32::from(entry.retry().to_wire()),
            effect: u32::from(entry.effect().to_wire()),
            ..ErrorStatus::default()
        },
    ))
}

/// A REQUEST frame of the card on `stream_id` (even: the reader refused an odd one) after `HELLO_ACK`: the RESPONSE
/// to send on the same stream, or the code of the protocol violation (`SESSION_ERROR`, then close). The work behind it
/// is [`renew`]; no h2 here.
fn on_request(
    st: &mut RenewSession,
    stream_id: u64,
    body: &[u8],
    console: &Console,
) -> Result<ChannelResponse, ErrorCode> {
    // RN-2: card streams are even, from 2, strictly increasing per session; a reused or older one is a violation
    if stream_id <= st.last_stream {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    st.last_stream = stream_id;
    let req = match ChannelRequest::decode(body) {
        Ok(r) => r,
        Err(BodyError::UnknownCriticalKey(_)) => return Err(err::ERR_UNKNOWN_REQUIRED_CAPABILITY),
        Err(_) => return Err(err::ERR_MALFORMED_MESSAGE),
    };
    // RN-2: `seq` counts the card's requests, strictly increasing
    if req.seq.get() <= st.last_seq {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    st.last_seq = req.seq.get();
    let node = st.node.to_text();
    let old = st.credential_generation;
    match renew(st, &req, console) {
        Ok(r) => {
            tracing::info!(
                f.node_id = %node,
                f.credential_generation_old = old,
                f.credential_generation_new = r.credential_generation.get(),
                "nvcc/1 credential renewed"
            );
            let body = r.encode().map_err(|_| err::ERR_INTERNAL)?;
            Ok(ChannelResponse {
                request_id: req.request_id,
                http_status: 200,
                error: None,
                headers: Vec::new(),
                operation_id: None,
                body: BodyDescriptor::Inline(body),
                critical_keys: Vec::new(),
            })
        }
        Err(Refusal::Violation(code)) => Err(code),
        Err(Refusal::Status(code)) => {
            tracing::warn!(
                f.node_id = %node,
                f.code = registry::lookup(code).map_or("unregistered", |e| e.name()),
                "nvcc/1 credential renewal refused"
            );
            let (http_status, status) = wire_status(code).ok_or(err::ERR_INTERNAL)?;
            Ok(ChannelResponse {
                request_id: req.request_id,
                http_status,
                error: Some(status),
                headers: Vec::new(),
                operation_id: None,
                body: BodyDescriptor::Empty,
                critical_keys: Vec::new(),
            })
        }
    }
}

/// RN-4's checks in order, then the renewal (RN-4) or the replay of the stored one (RN-5). On success the session's
/// nonce is consumed; on any refusal nothing is written and the nonce stays.
fn renew(
    st: &mut RenewSession,
    req: &ChannelRequest,
    console: &Console,
) -> Result<RenewResponse, Refusal> {
    use Refusal::{Status, Violation};
    // 1. SEAM-23 INV-CON-14: the only card-originated name this console serves is con.credential.renew (403)
    if !matches!(&req.op, ChannelOp::Named(n) if n == RENEW_OP) {
        return Err(Status(con::CON_ACTION_NOT_DELEGATED));
    }
    // 2. SEAM-23 INV-CON-15: the target is the session's own node (the SAN's), never another card (403)
    if req.target != st.node {
        return Err(Status(id::ID_ROLE_MISMATCH));
    }
    let body = match RenewRequest::decode(req.body.bytes()) {
        Ok(b) => b,
        Err(BodyError::UnknownCriticalKey(_)) => {
            return Err(Violation(err::ERR_UNKNOWN_REQUIRED_CAPABILITY));
        }
        Err(_) => return Err(Violation(err::ERR_MALFORMED_MESSAGE)),
    };
    // RN-2: the renewal's operation_key is required, in its shape (400)
    let Some(op_key) = req
        .operation_key
        .as_deref()
        .filter(|k| is_renew_operation_key(k))
    else {
        return Err(Status(err::ERR_MALFORMED_MESSAGE));
    };
    let now_ms = console.wall_ms();
    let nonce = st.nonce;
    let session_id = st.session_id;
    let node_text = st.node.to_text();
    let r = console.store.transact(|e| {
        // a record gone since admission keeps no channel (409)
        let Some(d) = e.device(&node_text) else {
            return Err(Status(con::CON_CREDENTIAL_REVOKED));
        };
        // 3. SEAM-23 INV-CON-15: the envelope's generations and revision, and the body's, are the record's and the
        // session's (409)
        let generations = req.binding_generation.get() == d.binding_generation
            && req.binding_generation.get() == st.binding_generation
            && req.credential_generation.get() == st.credential_generation
            && req.delegation_revision == d.delegation_revision
            && body.binding_generation == req.binding_generation
            && body.credential_generation == req.credential_generation
            && body.key_epoch == st.key_epoch;
        let fresh = st.credential_generation == d.credential_generation;
        // RN-5 (amended): the last renewal again, from the previous generation inside its window (until the first
        // new-generation session or the previous leaf's notAfter)
        let retry = !fresh
            && credential_generation_admissible(d, st.credential_generation, now_ms)
            && d.last_renew_operation_key.as_deref() == Some(op_key);
        if !generations || !(fresh || retry) {
            return Err(Status(con::CON_BINDING_STALE));
        }
        // RN-2: the key is derived from this binding and the generation being renewed; another one is stale (409)
        let expected = d
            .binding_id
            .as_deref()
            .and_then(|b| ConsoleBindingId::parse_text(b).ok())
            .map(|b| renew_operation_key(&b, st.credential_generation));
        if expected.as_deref() != Some(op_key) {
            return Err(Status(con::CON_BINDING_STALE));
        }
        // 4. SEAM-23 INV-CON-03: this session's HELLO_ACK nonce, single use (401)
        let Some(n) = nonce.filter(|n| verify_slices_are_equal(n, &body.renew_nonce).is_ok())
        else {
            return Err(Status(id::ID_KEY_POSSESSION_FAILED));
        };
        // 5. SEAM-23 INV-CON-03: pop_sig by the record's MK over this node, session, nonce and generation (401)
        let spki = enroll::unhex(&d.mk_spki_hex).unwrap_or_default();
        let digest = renew_digest(
            st.node.as_bytes(),
            session_id.as_bytes(),
            &n,
            body.credential_generation.get(),
        );
        if !enroll::verify(&spki, &digest, &body.pop_sig) {
            return Err(Status(id::ID_KEY_POSSESSION_FAILED));
        }
        // 6. a removed or revoked device renews nothing (409)
        if !not_revoked(d, body.credential_generation.get()) {
            return Err(Status(con::CON_CREDENTIAL_REVOKED));
        }
        if retry {
            // RN-5: the stored chain, byte-identical; nothing issued, nothing written
            return Ok((Vec::new(), stored_response(d).ok_or(Status(err::ERR_INTERNAL))?));
        }
        let next_g = d
            .credential_generation
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Status(err::ERR_INTERNAL))?;
        // SEAM-13 INV-ID-15: the same MK, binding generation and SAN, under this console's device-management CA; the
        // CA key signs inside the key store (INV-ID-14)
        let c = console
            .issuer
            .issue(
                &spki,
                &console.name.identity,
                &st.node,
                d.binding_generation,
                now_ms / 1000,
            )
            .map_err(|e| {
                tracing::error!(f.node_id = %d.node_id, f.error = %e, "nvcc/1 renewal: the credential could not be issued");
                Status(err::ERR_INTERNAL)
            })?;
        let mut next = d.clone();
        next.credential_generation = next_g.get();
        next.credential_chain_der_hex = c.chain.iter().map(|der| enroll::hex(der.as_ref())).collect();
        next.credential_not_after_unix_s = c.not_after;
        next.previous_credential_generation = Some(d.credential_generation);
        // RN-9: the previous leaf is pinned by its SHA-256; RN-5/RN-6 (amended): its window ends at its own notAfter
        next.previous_leaf_sha256_hex = d
            .credential_chain_der_hex
            .first()
            .and_then(|h| enroll::unhex(h))
            .map(|der| sha256_hex(&der));
        next.overlap_until_unix_ms = Some(d.credential_not_after_unix_s.saturating_mul(1000));
        next.last_renew_operation_key = Some(op_key.to_owned());
        let answer = RenewResponse {
            credential_generation: next_g,
            credential_chain: c.chain.iter().map(|der| der.as_ref().to_vec()).collect(),
            credential_not_after: c.not_after,
            critical_keys: Vec::new(),
        };
        // RN-4: one store transaction (one durable batch) for the credential, the overlap and the operation key
        Ok((vec![Rec::Device(next)], answer))
    });
    match r {
        Ok(answer) => {
            // RN-4: the nonce is consumed only on success
            st.nonce = None;
            Ok(answer)
        }
        Err(TxnError::Refused(refusal)) => Err(refusal),
        Err(TxnError::Store(_)) => Err(Status(auz::AUZ_DEPENDENCY_UNAVAILABLE)),
    }
}

/// The record's stored credential as a renew 200 body (RN-5).
fn stored_response(d: &RegisteredDevice) -> Option<RenewResponse> {
    let chain = d
        .credential_chain_der_hex
        .iter()
        .map(|c| enroll::unhex(c))
        .collect::<Option<Vec<_>>>()
        .filter(|c| !c.is_empty())?;
    Some(RenewResponse {
        credential_generation: NonZeroU64::new(d.credential_generation)?,
        credential_chain: chain,
        credential_not_after: d.credential_not_after_unix_s,
        critical_keys: Vec::new(),
    })
}

#[cfg(test)]
impl Console {
    /// The record of `node`, as the store holds it.
    #[allow(clippy::expect_used)]
    pub(crate) fn device_for_test(&self, node: &NodeId) -> RegisteredDevice {
        self.store
            .read(|e| e.device(&node.to_text()).cloned())
            .expect("read the store")
            .expect("the device")
    }

    /// The device-management CA certificate and the console identity the credentials name.
    pub(crate) fn issuer_for_test(&self) -> (CertificateDer<'static>, String) {
        (self.issuer.ca_cert().clone(), self.name.identity.clone())
    }

    /// Registers `node` with the card key `mk_spki` at binding generation `g` the way a consuming redeem does (the
    /// credential from this console's issuer, `issue_mgmt_credential`), and returns the chain `[leaf, CA]`.
    #[allow(clippy::expect_used)]
    pub(crate) fn register_for_test(
        &self,
        node: &NodeId,
        mk_spki: &[u8],
        g: u64,
    ) -> Vec<CertificateDer<'static>> {
        let c = self
            .issuer
            .issue(mk_spki, &self.name.identity, node, g, self.wall_ms() / 1000)
            .expect("issue the credential");
        let d = RegisteredDevice {
            node_id: node.to_text(),
            mk_spki_hex: enroll::hex(mk_spki),
            fingerprint: "nvfp1:test".to_owned(),
            binding_generation: g,
            credential_generation: 1,
            delegation_revision: 1,
            delegated_actions: vec!["observe".to_owned()],
            state: "registered".to_owned(),
            device_authorization_id: "dz_test".to_owned(),
            registered_unix_ms: self.wall_ms(),
            credential_chain_der_hex: c.chain.iter().map(|d| enroll::hex(d.as_ref())).collect(),
            credential_not_after_unix_s: c.not_after,
            binding_id: None,
            previous_credential_generation: None,
            previous_leaf_sha256_hex: None,
            overlap_until_unix_ms: None,
            last_renew_operation_key: None,
            labels: std::collections::BTreeMap::new(),
            groups: Vec::new(),
            revision: 0,
            revoked_credential_floor: 0,
        };
        self.store
            .transact(|_| Ok::<_, ()>((vec![Rec::Device(d)], ())))
            .expect("store the device");
        c.chain
    }

    /// The test hook of RN-5/RN-6 (amended): moves the end of `node`'s previous-generation window, the stored previous
    /// leaf's `notAfter` (Unix milliseconds), as if that `notAfter` had been reached.
    #[allow(clippy::expect_used)]
    pub(crate) fn set_previous_not_after_for_test(&self, node: &NodeId, unix_ms: u64) {
        self.store
            .transact(|e| {
                let mut d = e.device(&node.to_text()).cloned().ok_or(())?;
                d.overlap_until_unix_ms = Some(unix_ms);
                Ok::<_, ()>((vec![Rec::Device(d)], ()))
            })
            .expect("store the device");
    }

    /// The console's clock, Unix milliseconds.
    pub(crate) fn wall_ms_for_test(&self) -> u64 {
        self.wall_ms()
    }

    /// The console's clock, Unix seconds.
    pub(crate) fn wall_s_for_test(&self) -> u64 {
        self.wall_ms() / 1000
    }

    /// Marks `node` removed.
    #[allow(clippy::expect_used)]
    pub(crate) fn remove_for_test(&self, node: &NodeId) {
        self.store
            .transact(|e| {
                let mut d = e.device(&node.to_text()).cloned().ok_or(())?;
                d.state = REMOVED.to_owned();
                Ok::<_, ()>((vec![Rec::Device(d)], ()))
            })
            .expect("store the device");
    }
}
