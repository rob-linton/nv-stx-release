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
//! - **Node-route calls** (WP-D1-02): [`Channels::send_http`] hands a live session one [`HttpOp`], sent as a REQUEST
//!   `op = {method, path}` on the console's next odd stream; the card's RESPONSE goes back to the caller unchanged. One
//!   console command is outstanding at a time (a delegation update or a call). No answer within [`HTTP_TTL_MS`] closes
//!   the session and drops the reply, so the caller sees an unknown outcome, never a success.
//! - **Desired-state receipts** (WP-D1-01 T5; SEAM-23 §3.15.3). Feature bit 5 `channel.desired-state-receipt` is
//!   offered by every console and enabled when the card offers it. HELLO key 24 is stored on the record
//!   (`desired_state_revision_seen`) and, when it equals the current revision, settles that revision's receipt
//!   `delivered`. On a session with the bit, a receipt still due is sent after the first delegation change, and a
//!   `PUT …/desired-state` hands the next one to the live session ([`Channels::send_receipt`]); the card's 200 or
//!   refusal is stored for that revision and binding generation, an overdue or unknown outcome leaves it pending.
//! - **Role facts** (WP-D3-29 t6b; SEAM-23 owner rulings RE-1, RE-6 of 10 November 2026). HELLO key 20.3's known
//!   `DeploymentRole` names and key 20.4 `role_assignment` are stored on the record (`observed_roles`,
//!   `role_assignment`, `roles_as_of_unix_ms`) in the binding write, only when they changed. Display and selection only.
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
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::cbor::BodyError;
use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelOp, ChannelRequest, ChannelResponse, DELEGATION_TTL_MS,
    DELEGATION_UPDATE_OP, DESIRED_STATE_PUT_OP, DelegationAnswer, DelegationUpdate, DevBinding,
    HttpMethod, RENEW_OP, RenewRequest, RenewResponse, RequestHeader, is_renew_operation_key,
};
use nv_stx_console_proto::frame::{
    DEFAULT_MAX_FRAME_BODY, FLAG_END_STREAM, FrameError, FrameHeader, FrameType, HEADER_LEN, Side,
    check_stream,
};
use nv_stx_console_proto::hello::{
    ChannelLimits, CredentialStatus, DEFAULT_HEARTBEAT_MS, FeatureSet, Hello, HelloAck, ModeCode,
    PROTO_MINOR, ProcessInstance, feature,
};
use nv_stx_console_proto::receipt::{DesiredStatePut, RECEIPT_TTL_MS};
use nv_stx_console_proto::session::{GoAway, PING_BODY_LEN, SessionError, StatusFields};
use nv_stx_errors::map::problem::http_status_for;
use nv_stx_errors::map::rpc::ErrorStatus;
use nv_stx_errors::{ErrorCode, auz, con, err, id, registry};
use nv_stx_identity::cert::{
    CredentialRefusal, check_mgmt_credential, renew_digest, renew_operation_key,
};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{
    ChannelSessionId, ConsoleBindingId, DevSessionId, NodeId, OperationId, PrincipalId, RequestId,
};
use nv_stx_types::topology::DeploymentRole;
use rustls::pki_types::CertificateDer;
use rustls::server::danger::ClientCertVerifier;
use serde::Serialize;
use tokio::sync::{Notify, OwnedSemaphorePermit, mpsc, oneshot};
use tokio::time::Instant;

use super::{Console, REQUEST_DEADLINE, enroll, entropy, problem};
use crate::store::{
    DesiredReceipt, PendingDelegation, Rec, ReceiptState, RegisteredDevice, TxnError,
};

/// The §3.8 route suffix, content type and generation headers, shared with the card end (S1.9 C1b-2).
pub(crate) use nv_stx_console_proto::session::{
    BINDING_GENERATION_HEADER, CHANNEL_CONTENT_TYPE, CHANNEL_SUFFIX, CREDENTIAL_GENERATION_HEADER,
};
/// Concurrent h2 streams per connection: one channel stream and a few refused requests.
pub(crate) const H2_MAX_STREAMS: u32 = 4;
/// R-C7: a peer silent for this many heartbeats is dead.
pub(crate) const SILENCE_HEARTBEATS: u64 = 3;
/// The features every console offers: `channel.core`, and `channel.desired-state-receipt` (WP-D1-01 T5; SEAM-23
/// §3.15.3), negotiated as `channel.dev` is: offered here, enabled in HELLO_ACK key 12 only when the card offers it.
const SUPPORTED: FeatureSet = FeatureSet::EMPTY
    .with(feature::CHANNEL_CORE)
    .with(feature::CHANNEL_DESIRED_STATE_RECEIPT);

/// The features a console of role byte `role` offers (WP-D1-01 T6a; nv-stx3's ruling, 8 November 2026): `channel.dev`
/// only in role `pdk` (SEAM-23 OD-CON-25: a production console never serves development).
pub(crate) const fn supported(role: u8) -> FeatureSet {
    if role == crate::store::ROLE_PDK {
        SUPPORTED.with(feature::CHANNEL_DEV)
    } else {
        SUPPORTED
    }
}

/// HELLO_ACK key 12: the card's offer ∩ this console's (`supported(role)`).
pub(crate) const fn enabled(card_supported: FeatureSet, role: u8) -> FeatureSet {
    FeatureSet::from_bits(card_supported.bits() & supported(role).bits())
}

/// The registry states of a removed device and of one whose credential an administrator revoked (SEAM-23 §3.6.2,
/// §3.7.3; WP-D1-01 T5c): neither keeps or opens a channel, nor renews.
pub(crate) const REMOVED: &str = "removed";
pub(crate) const REVOKED: &str = "revoked";

/// Whether `d` may hold a channel at credential generation `cg`: not removed or revoked, and `cg` above the revoked
/// floor (§3.6.2: HELLO with any generation ≤ revoked is refused).
pub(crate) fn not_revoked(d: &RegisteredDevice, cg: u64) -> bool {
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

/// What became of a delegation update the console sent (WP-D1-01 T5b; owner rulings R-C3-2, R-C3-9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Settled {
    /// The card answered 200: the record holds its effective set and the proposed revision, and the pending change is
    /// cleared.
    Applied,
    /// The card refused it with this code: the pending change is cleared, nothing else changed.
    Refused(ErrorCode),
    /// No answer was stored (no live session, a timeout, a disconnect, or the card's own outcome unknown): the
    /// pending change stays and is sent again after the card's next HELLO (R-C3-2).
    Unknown,
}

/// A `dev.*` call for a live session (WP-D1-01 T6c): the op and the development binding's caller-side keys; the
/// session fills keys 1-2 (this card, its binding generation) so key 14 always matches the envelope. A read has no
/// `body` and no `operation_key`; a write (`dev.workspace.*`, WP-D1-04 task 5) carries both.
#[derive(Clone, Debug)]
pub(crate) struct DevCall {
    pub(crate) op: &'static str,
    pub(crate) principal: PrincipalId,
    pub(crate) dev_session_id: DevSessionId,
    pub(crate) development_epoch: NonZeroU64,
    pub(crate) ttl_ms: u64,
    pub(crate) body: Option<Vec<u8>>,
    pub(crate) operation_key: Option<String>,
}

/// The card's answer to a [`DevCall`]: the 200's inline body, or the refusal's code.
pub(crate) type DevAnswer = Result<Vec<u8>, ErrorCode>;

/// Console-originated work handed to a live session, and where its outcome goes.
enum Command {
    /// A delegation change (T5b), sent as `con.delegation.update`.
    Delegation {
        pending: PendingDelegation,
        reply: oneshot::Sender<Settled>,
    },
    /// A `dev.*` read (T6c).
    Dev {
        call: DevCall,
        reply: oneshot::Sender<DevAnswer>,
    },
    /// A channel-delegable node route (WP-D1-02, the deployment executor's): the card's RESPONSE goes to `reply`; a
    /// dropped sender (no answer in [`HTTP_TTL_MS`], or the session lost) is an unknown outcome.
    Http {
        op: HttpOp,
        reply: oneshot::Sender<ChannelResponse>,
    },
    /// The device's due desired-state receipt (T5): the session signs the record's current revision when it sends.
    /// The reply fires once the outcome is stored, or is dropped when there was nothing to send or no answer.
    Receipt { reply: oneshot::Sender<()> },
}

fn busy_or_gone<T>(e: mpsc::error::TrySendError<T>) -> ErrorCode {
    match e {
        mpsc::error::TrySendError::Full(_) => con::CON_CHANNEL_BUSY,
        mpsc::error::TrySendError::Closed(_) => con::CON_CHANNEL_DISCONNECTED,
    }
}

/// What a live session's accepted HELLO and its HELLO_ACK said (WP-D1-01 T6b): the card's mode and development
/// epoch, and whether `channel.dev` is enabled on the session. `POST /dev/v1/sessions/{ds}/start` pins from it.
/// WP-D1-02 task 6 adds the core the card runs (HELLO keys 14-16) and its `pending_operations` (key 21), which a
/// core-upgrade job reads after the card's restart (SEAM-23 §3.19).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Observed {
    pub(crate) mode: ModeCode,
    pub(crate) epoch: u64,
    pub(crate) dev: bool,
    /// Key 14: the card's process instance (a new one after any restart).
    pub(crate) process: ProcessInstance,
    /// Key 15: the running core's artifact digest.
    pub(crate) loaded_core: ArtifactDigest,
    /// Key 16: SEAM-19's journal `core_generation`.
    pub(crate) core_generation: u64,
    /// Key 21: the operations the card reports non-terminal, by ID.
    pub(crate) pending_operations: Vec<OperationId>,
    /// `channel.desired-state-receipt` enabled on the session (T5).
    pub(crate) receipts: bool,
    /// Key 20.2: the card reports its selected data stack ready (the dev readiness projection, WP-D1-04 task 3).
    pub(crate) data_ready: bool,
}

/// One node-route call over the channel (the card runs SEAM-23 §3.12 checks 1-9, then step 10 serves the route): its
/// method, path, action group, `operation_key` (the route's `Idempotency-Key`), allowlisted headers and inline body (at
/// most `MAX_INLINE_BODY`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HttpOp {
    pub(crate) method: HttpMethod,
    pub(crate) path: String,
    pub(crate) group: ActionGroup,
    pub(crate) operation_key: Option<String>,
    /// Request key 10, the route's `If-Match` (SEAM-23 §3.11.1): non-empty, header-safe text.
    pub(crate) expected_revision: Option<String>,
    pub(crate) headers: Vec<(RequestHeader, String)>,
    pub(crate) body: Vec<u8>,
}

/// How long the console waits for the card's RESPONSE to an [`HttpOp`] before its outcome is unknown and the session
/// closes (a reserve, one inline chunk or a read: the card answers from its own store).
pub(crate) const HTTP_TTL_MS: u64 = 30_000;

/// One live session in the table.
struct Live {
    session_id: ChannelSessionId,
    connected_unix_ms: u64,
    observed: Observed,
    supersede: Option<oneshot::Sender<Ended>>,
    /// Console-originated work for the session: one outstanding at a time (capacity 1; more is `CON_CHANNEL_BUSY`).
    commands: mpsc::Sender<Command>,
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
        observed: Observed,
    ) -> (oneshot::Receiver<Ended>, mpsc::Receiver<Command>) {
        let (tx, rx) = oneshot::channel();
        let (commands, inbox) = mpsc::channel(1);
        let older = self.table().insert(
            node.to_owned(),
            Live {
                session_id,
                connected_unix_ms,
                observed,
                supersede: Some(tx),
                commands,
            },
        );
        // SEAM-23 INV-CON-43: at most one session per device; the older one is told to go away
        if let Some(mut older) = older
            && let Some(tx) = older.supersede.take()
        {
            let _ = tx.send(Ended::Superseded);
        }
        (rx, inbox)
    }

    /// Whether `node` has a live session now.
    pub(crate) fn is_live(&self, node: &str) -> bool {
        self.table().contains_key(node)
    }

    /// What `node`'s current live session's HELLO said, or `None` without one (T6b; never an earlier session's).
    pub(crate) fn observed(&self, node: &str) -> Option<Observed> {
        self.table().get(node).map(|l| l.observed.clone())
    }

    /// Hands `pending` to `node`'s live session, which sends it as `con.delegation.update` and settles the record;
    /// the receiver gets the outcome (a dropped sender means [`Settled::Unknown`]). `CON_CHANNEL_DISCONNECTED` when no
    /// session is live, `CON_CHANNEL_BUSY` when it already holds one.
    pub(crate) fn send_delegation(
        &self,
        node: &str,
        pending: PendingDelegation,
    ) -> Result<oneshot::Receiver<Settled>, ErrorCode> {
        let t = self.table();
        let live = t.get(node).ok_or(con::CON_CHANNEL_DISCONNECTED)?;
        let (reply, rx) = oneshot::channel();
        live.commands
            .try_send(Command::Delegation { pending, reply })
            .map_err(busy_or_gone)?;
        Ok(rx)
    }

    /// Hands `op` to `node`'s live session, which sends it as a REQUEST and passes the card's RESPONSE to the receiver
    /// (a dropped sender is an unknown outcome). `CON_CHANNEL_DISCONNECTED` when no session is live, `CON_CHANNEL_BUSY`
    /// when it already holds a command: in both cases nothing was sent.
    pub(crate) fn send_http(
        &self,
        node: &str,
        op: HttpOp,
    ) -> Result<oneshot::Receiver<ChannelResponse>, ErrorCode> {
        let t = self.table();
        let live = t.get(node).ok_or(con::CON_CHANNEL_DISCONNECTED)?;
        let (reply, rx) = oneshot::channel();
        live.commands
            .try_send(Command::Http { op, reply })
            .map_err(busy_or_gone)?;
        Ok(rx)
    }

    /// Hands the `dev.*` read `call` to `node`'s live session (T6c); the receiver gets the card's answer, and a dropped
    /// sender means the session ended or the answer was overdue. `CON_CHANNEL_DISCONNECTED` when no session is live,
    /// `CON_CHANNEL_BUSY` when it already holds one command.
    pub(crate) fn send_dev(
        &self,
        node: &str,
        call: DevCall,
    ) -> Result<oneshot::Receiver<DevAnswer>, ErrorCode> {
        let t = self.table();
        let live = t.get(node).ok_or(con::CON_CHANNEL_DISCONNECTED)?;
        let (reply, rx) = oneshot::channel();
        live.commands
            .try_send(Command::Dev { call, reply })
            .map_err(busy_or_gone)?;
        Ok(rx)
    }

    /// Asks `node`'s live session to send the device's due desired-state receipt (T5); the receiver fires once its
    /// outcome is stored (a dropped sender: nothing was due, or no answer was stored). `CON_CHANNEL_DISCONNECTED` when
    /// no session is live, `CON_ACTION_NOT_DELEGATED` when the session did not negotiate receipts, `CON_CHANNEL_BUSY`
    /// when it already holds one command; in each case the receipt stays `pending` for the next session.
    pub(crate) fn send_receipt(&self, node: &str) -> Result<oneshot::Receiver<()>, ErrorCode> {
        let t = self.table();
        let live = t.get(node).ok_or(con::CON_CHANNEL_DISCONNECTED)?;
        if !live.observed.receipts {
            return Err(con::CON_ACTION_NOT_DELEGATED);
        }
        let (reply, rx) = oneshot::channel();
        live.commands
            .try_send(Command::Receipt { reply })
            .map_err(busy_or_gone)?;
        Ok(rx)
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
    if !hello
        .features_required
        .unknown_in(supported(console.role()))
        .is_empty()
    {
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
        || !hello_revision_ok(hello.delegation_revision, &a.record)
    {
        return Err(con::CON_BINDING_STALE);
    }
    Ok(())
}

/// R-C5 key 7 with R-C3-2: the record's delegation revision, or a pending change's proposed one (the card applied it
/// and its answer was lost; the update sent after HELLO_ACK replays it).
fn hello_revision_ok(revision: u64, d: &RegisteredDevice) -> bool {
    revision == d.delegation_revision
        || d.pending_delegation
            .as_ref()
            .is_some_and(|p| p.proposed == revision)
}

/// The role facts of `hello` (SEAM-23 owner ruling RE-1): the key 20.3 role names that are SEAM-11 `DeploymentRole`
/// text forms, each once, in code order (a name this console does not know is left out), and key 20.4. Display and
/// selection only (§3.7 DeviceObserved).
pub(crate) fn hello_role_facts(hello: &Hello) -> (Vec<String>, bool) {
    let mut roles: Vec<DeploymentRole> = hello
        .readiness
        .roles
        .iter()
        .filter_map(|r| r.role.parse::<DeploymentRole>().ok())
        .collect();
    roles.sort_by_key(|r| r.code());
    roles.dedup();
    (
        roles.into_iter().map(|r| r.as_str().to_owned()).collect(),
        hello.readiness.role_assignment,
    )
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
        // T5 (§3.15.3): HELLO key 24 is the card's last accepted revision (its binding's key 19); one equal to the
        // current revision settles that revision's receipt delivered (its answer was lost), so it is not sent again
        next.desired_state_revision_seen = hello.desired_state_revision_seen;
        // WP-D3-29 t6b (RE-1, RE-6): the card's role facts, written only when this HELLO changes them
        let (roles, assignment) = hello_role_facts(hello);
        if roles != d.observed_roles || assignment != d.role_assignment {
            tracing::info!(
                f.node_id = %d.node_id,
                f.role_assignment = assignment,
                f.roles = roles.len(),
                "console: the card's HELLO changed its role facts"
            );
            next.observed_roles = roles;
            next.role_assignment = assignment;
            next.roles_as_of_unix_ms = Some(now_ms);
        }
        if let (Some(seen), Some(s)) = (hello.desired_state_revision_seen, &d.desired)
            && seen == s.revision
            && super::desired::receipt_due(d)
        {
            next.desired_receipt = Some(crate::store::DesiredReceipt {
                revision: seen,
                binding_generation: d.binding_generation,
                state: crate::store::ReceiptState::Delivered,
                code: None,
            });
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
        // the batch may be durable and carries no C1 record, so no reconcile identity exists on this wire: the caller
        // closes with no answer, never a definite failure (SEAM-20 INV-ERR-13)
        Err(TxnError::Store(nv_stx_auth::local::StoreError::OutcomeUnknown)) => {
            Err(err::ERR_OUTCOME_UNKNOWN)
        }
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
        if code == err::ERR_OUTCOME_UNKNOWN {
            tracing::error!(f.node_id = %a.record.node_id, "nvcc/1 HELLO: the binding write's outcome is unknown; the session closes with no answer");
            return;
        }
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
    // D329a-R5: the stored role, the one this console's redeem gave the card
    let Some(console_role) = super::role::wire_role(console) else {
        return session_error(&mut send, err::ERR_INTERNAL);
    };
    let hb = console.channels.heartbeat_ms();
    let limits = ChannelLimits::DEFAULT.negotiate(&hello.limits_offer);
    let features_enabled = enabled(hello.features_supported, console.role());
    let ack = HelloAck {
        // the highest common minor: this console speaks minor PROTO_MINOR (0), which every card minor covers
        proto_minor: PROTO_MINOR,
        features_required: FeatureSet::EMPTY,
        console_id: console.store.identity().console_id,
        console_role,
        session_id,
        binding_generation: hello.binding_generation,
        credential_status: CredentialStatus::Ok,
        limits,
        heartbeat_ms: NonZeroU64::new(hb).unwrap_or(NonZeroU64::MIN),
        renew_nonce: nonce,
        console_time_ms: console.wall_ms(),
        // T6a: what this session may use, channel.dev only in role pdk
        features_enabled: Some(features_enabled),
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
    let receipts = features_enabled.contains(feature::CHANNEL_DESIRED_STATE_RECEIPT);
    let observed = Observed {
        mode: hello.mode,
        epoch: hello.development_epoch.get(),
        dev: features_enabled.contains(feature::CHANNEL_DEV),
        process: hello.process,
        loaded_core: hello.loaded_core,
        core_generation: hello.core_generation,
        pending_operations: hello.pending_operations.iter().map(|p| p.op_id).collect(),
        receipts,
        data_ready: hello.readiness.data_ready,
    };
    let (mut superseded, mut commands) =
        console
            .channels
            .open(node, session_id, console.wall_ms(), observed);
    // §3.6.2: a revoke is durable before it ends the table's session, so one that landed after pin_binding and before
    // this session was in the table is seen here; one that lands later finds the session in the table
    let cg = hello.credential_generation.get();
    let current = console.store.read(|e| {
        e.device(node)
            .filter(|d| not_revoked(d, cg))
            .map(|d| (d.pending_delegation.clone(), super::desired::receipt_due(d)))
    });
    let Ok(Some((pending, receipt_due))) = current else {
        console.channels.close(node, &session_id);
        return session_error(&mut send, con::CON_CREDENTIAL_REVOKED);
    };
    // T6b (SEAM-23 §3.20.1): sessions pinned to another epoch are invalidated, durably, before the console acts on this
    // HELLO further; a fence it cannot write ends the session
    if super::dev::fence(console, node, hello.mode, hello.development_epoch.get()).is_err() {
        console.channels.close(node, &session_id);
        return session_error(&mut send, auz::AUZ_DEPENDENCY_UNAVAILABLE);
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
        delegation_revision: hello.delegation_revision,
        console_stream: 0,
        console_seq: 0,
    };
    if send.send_data(ack, false).is_ok() {
        let mut io = SessionIo {
            reader: &mut reader,
            recv: &mut recv,
            send: &mut send,
            superseded: &mut superseded,
            commands: &mut commands,
        };
        // R-C3-2: a change the card has not answered goes first, at the session's revision (a replay when the card
        // applied it and the answer was lost); T5: then a receipt still due, on a session that negotiated receipts
        run(
            &mut io,
            hb,
            limits.max_frame_body,
            &mut st,
            First {
                delegation: pending,
                receipt: receipts && receipt_due,
            },
            console,
        )
        .await;
    }
    console.channels.close(node, &session_id);
    tracing::info!(f.node_id = %node, f.session_id = %session_id.to_text(), "nvcc/1 session closed");
}

/// A session's channel ends and its table inputs.
struct SessionIo<'a> {
    reader: &'a mut FrameReader,
    recv: &'a mut RecvStream,
    send: &'a mut SendStream<Bytes>,
    superseded: &'a mut oneshot::Receiver<Ended>,
    commands: &'a mut mpsc::Receiver<Command>,
}

/// What the console's one outstanding REQUEST waits for.
enum Waiting {
    /// A delegation update: the change it carries and who waits for the outcome (T5b).
    Delegation {
        pending: PendingDelegation,
        reply: Option<oneshot::Sender<Settled>>,
    },
    /// A `dev.*` read: who waits for the card's answer (T6c).
    Dev { reply: oneshot::Sender<DevAnswer> },
    /// A desired-state receipt of `revision`, and who waits for its outcome to be stored (T5).
    Receipt {
        revision: u64,
        reply: Option<oneshot::Sender<()>>,
    },
}

/// What a session sends before it takes commands: a delegation change the card has not answered (R-C3-2), then a
/// desired-state receipt still due (T5).
struct First {
    delegation: Option<PendingDelegation>,
    receipt: bool,
}

/// The console's one outstanding REQUEST (R-C3-2): its stream, ID, what it waits for and when the card's answer is
/// overdue.
struct Outstanding {
    stream: u64,
    request_id: RequestId,
    waiting: Waiting,
    deadline: Instant,
}

/// The console's one outstanding [`HttpOp`] REQUEST: its stream, ID, who waits for the RESPONSE and when it is overdue.
struct HttpOutstanding {
    stream: u64,
    request_id: RequestId,
    reply: oneshot::Sender<ChannelResponse>,
    deadline: Instant,
}

/// The session loop after HELLO_ACK.
#[allow(clippy::too_many_lines)]
async fn run(
    io: &mut SessionIo<'_>,
    hb: u64,
    max_body: u32,
    st: &mut RenewSession,
    first: First,
    console: &Console,
) {
    let SessionIo {
        reader,
        recv,
        send,
        superseded,
        commands,
    } = io;
    let mut outstanding: Option<Outstanding> = None;
    let mut http_out: Option<HttpOutstanding> = None;
    if let Some(p) = first.delegation {
        match send_update(send, st, p, None) {
            Ok(o) => outstanding = Some(o),
            Err(code) => return session_error(send, code),
        }
    }
    // T5: a receipt still due at HELLO goes out once nothing is outstanding: no console REQUEST and no node-route call
    // (WP-D1-02's one-command-at-a-time rule)
    let mut receipt_queued = first.receipt;
    let mut inbox_open = true;
    // T6c, T5: the stream of a dev.* read or a receipt whose answer was overdue; its late RESPONSE is dropped, never a
    // protocol error. An overdue node-route call never lands here: it closes the session (its outcome is unknown), so
    // no late http RESPONSE can arrive, and a RESPONSE is matched to `http_out` by its stream before this is read
    let mut overdue: Option<u64> = None;
    let period = Duration::from_millis(hb);
    let silence = Duration::from_millis(hb.saturating_mul(SILENCE_HEARTBEATS));
    let mut ping = tokio::time::interval_at(Instant::now() + period, period);
    let mut ping_seq: u64 = 0;
    let mut last_seen = Instant::now();
    loop {
        if outstanding.is_none() && http_out.is_none() && receipt_queued {
            receipt_queued = false;
            match send_receipt(send, st, console, None) {
                Ok(o) => outstanding = o,
                Err(code) => return session_error(send, code),
            }
        }
        tokio::select! {
            cmd = commands.recv(), if inbox_open && outstanding.is_none() && http_out.is_none() => {
                let Some(cmd) = cmd else {
                    inbox_open = false;
                    continue;
                };
                let sent = match cmd {
                    Command::Delegation { pending, reply } => send_update(send, st, pending, Some(reply)).map(Some),
                    Command::Dev { call, reply } => send_dev(send, st, &call, reply).map(Some),
                    Command::Receipt { reply } => send_receipt(send, st, console, Some(reply)),
                    Command::Http { op, reply } => match send_http(send, st, &op) {
                        Ok((stream, request_id)) => {
                            http_out = Some(HttpOutstanding {
                                stream,
                                request_id,
                                reply,
                                deadline: Instant::now() + Duration::from_millis(HTTP_TTL_MS),
                            });
                            continue;
                        }
                        Err(code) => return session_error(send, code),
                    },
                };
                match sent {
                    Ok(o) => outstanding = o,
                    Err(code) => return session_error(send, code),
                }
            }
            // no RESPONSE to the node-route call in its ttl: the outcome is unknown (the dropped reply says so), the
            // session closes, and the caller reconciles by the call's operation_key on a later session
            () = sleep_until_or_never(http_out.as_ref().map(|o| o.deadline)) => {
                tracing::warn!(f.node_id = %st.node.to_text(), "nvcc/1 node-route call unanswered, closing");
                send.send_reset(h2::Reason::CANCEL);
                return;
            }
            () = sleep_until_or_never(outstanding.as_ref().map(|o| o.deadline)) => {
                // T6c: an overdue dev.* read is answered CON_REQUEST_EXPIRED; the session stays up
                if let Some(Outstanding { stream, waiting: Waiting::Dev { reply }, .. }) =
                    outstanding.take_if(|o| matches!(o.waiting, Waiting::Dev { .. }))
                {
                    tracing::warn!(f.node_id = %st.node.to_text(), "nvcc/1 dev.* read unanswered within its ttl");
                    let _ = reply.send(Err(con::CON_REQUEST_EXPIRED));
                    overdue = Some(stream);
                    continue;
                }
                // T5: an overdue receipt stays pending (the next session's HELLO key 24 settles it); the session stays
                // up
                if let Some(Outstanding { stream, waiting: Waiting::Receipt { revision, .. }, .. }) =
                    outstanding.take_if(|o| matches!(o.waiting, Waiting::Receipt { .. }))
                {
                    tracing::warn!(
                        f.node_id = %st.node.to_text(),
                        f.revision = revision,
                        "nvcc/1 desired-state receipt unanswered within its ttl; it stays pending"
                    );
                    overdue = Some(stream);
                    continue;
                }
                // R-C3-2: no answer in the update's ttl; the change stays pending and the next HELLO settles it
                tracing::warn!(f.node_id = %st.node.to_text(), "nvcc/1 delegation update unanswered, closing");
                send.send_reset(h2::Reason::CANCEL);
                return;
            }
            ended = &mut **superseded => {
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
                                // an unknown outcome: no SESSION_ERROR (a definite failure), the session just closes
                                Err(code) if code == err::ERR_OUTCOME_UNKNOWN => {
                                    tracing::error!("nvcc/1 renewal: the batch's outcome is unknown; the session closes with no answer");
                                    return;
                                }
                                Err(code) => return session_error(send, code),
                            }
                        }
                        // the card's answer to the outstanding node-route call, handed to its caller unchanged
                        FrameType::Response if http_out.as_ref().is_some_and(|o| o.stream == header.stream_id) => {
                            let Some(o) = http_out.take() else {
                                return session_error(send, err::ERR_INTERNAL);
                            };
                            let Some(resp) = ChannelResponse::decode(&body).ok().filter(|r| r.request_id == o.request_id)
                            else {
                                return session_error(send, err::ERR_MALFORMED_MESSAGE);
                            };
                            let _ = o.reply.send(resp);
                        }
                        // R-C3-2: the card's answer to the console's one outstanding REQUEST; any other is unsolicited
                        FrameType::Response => {
                            let Some(o) = outstanding.take_if(|o| o.stream == header.stream_id) else {
                                // T6c, T5: the late answer to an overdue dev.* read or receipt is dropped
                                if overdue.take_if(|s| *s == header.stream_id).is_some() {
                                    continue;
                                }
                                return session_error(send, err::ERR_MALFORMED_MESSAGE);
                            };
                            let (pending, reply) = match o.waiting {
                                Waiting::Delegation { pending, reply } => (pending, reply),
                                Waiting::Dev { reply } => {
                                    let Some(a) = dev_answer(o.request_id, &body) else {
                                        return session_error(send, err::ERR_MALFORMED_MESSAGE);
                                    };
                                    let _ = reply.send(a);
                                    continue;
                                }
                                Waiting::Receipt { revision, reply } => {
                                    if on_receipt_response(st, o.request_id, revision, &body, console).is_none() {
                                        return session_error(send, err::ERR_MALFORMED_MESSAGE);
                                    }
                                    if let Some(reply) = reply {
                                        let _ = reply.send(());
                                    }
                                    continue;
                                }
                            };
                            let Some(settled) = on_response(st, o.request_id, &pending, &body, console) else {
                                return session_error(send, err::ERR_MALFORMED_MESSAGE);
                            };
                            let replayed = st.delegation_revision == pending.proposed;
                            if let Some(reply) = reply {
                                let _ = reply.send(settled);
                            }
                            // the HELLO claimed the pending revision and the card refused the replay: the revision it
                            // holds is not one this console stored, so it is never adopted
                            if replayed && matches!(settled, Settled::Refused(_)) {
                                return session_error(send, con::CON_BINDING_STALE);
                            }
                            // the card's outcome is unknown: the next HELLO settles it
                            if settled == Settled::Unknown {
                                send.send_reset(h2::Reason::CANCEL);
                                return;
                            }
                        }
                        // the card closes the session
                        FrameType::GoAway | FrameType::SessionError => {
                            let _ = send.send_data(Bytes::new(), true);
                            return;
                        }
                        // R-C3: no DATA, EVENT, CANCEL or WINDOW_UPDATE yet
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

/// Sleeps until `deadline`, or forever when there is none.
async fn sleep_until_or_never(deadline: Option<Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending().await,
    }
}

/// Sends `op` on the console's next odd stream with the next console `seq` (the update's numbering), as a node-route
/// REQUEST at the session's generations and revision: its stream and request ID. The code is the `SESSION_ERROR` to
/// close with when it cannot be built or sent.
fn send_http(
    send: &mut SendStream<Bytes>,
    st: &mut RenewSession,
    op: &HttpOp,
) -> Result<(u64, RequestId), ErrorCode> {
    let (Some(bg), Some(cg), Ok(request_id)) = (
        NonZeroU64::new(st.binding_generation),
        NonZeroU64::new(st.credential_generation),
        RequestId::generate(&mut entropy()),
    ) else {
        return Err(err::ERR_INTERNAL);
    };
    let stream = if st.console_stream == 0 {
        1
    } else {
        st.console_stream.checked_add(2).ok_or(err::ERR_INTERNAL)?
    };
    let seq = st
        .console_seq
        .checked_add(1)
        .and_then(NonZeroU64::new)
        .ok_or(err::ERR_INTERNAL)?;
    let req = ChannelRequest {
        request_id,
        seq,
        target: st.node,
        binding_generation: bg,
        credential_generation: cg,
        delegation_revision: st.delegation_revision,
        action_group: op.group,
        op: ChannelOp::Http {
            method: op.method,
            path: op.path.clone(),
            query: None,
        },
        operation_key: op.operation_key.clone(),
        expected_revision: op.expected_revision.clone(),
        headers: op.headers.clone(),
        ttl_ms: HTTP_TTL_MS,
        // key 14 only on a named `dev.*` operation; a node route never carries it
        dev: None,
        body: if op.body.is_empty() {
            BodyDescriptor::Empty
        } else {
            BodyDescriptor::Inline(op.body.clone())
        },
        critical_keys: Vec::new(),
    };
    let f = req
        .encode()
        .ok()
        .and_then(|b| frame_on(FrameType::Request, 0, stream, &b))
        .ok_or(err::ERR_INTERNAL)?;
    send.send_data(f, false).map_err(|_| err::ERR_INTERNAL)?;
    st.console_stream = stream;
    st.console_seq = seq.get();
    tracing::debug!(
        f.node_id = %st.node.to_text(),
        f.method = op.method.name(),
        f.path = %op.path,
        "nvcc/1 node-route call sent"
    );
    Ok((stream, request_id))
}

/// Sends `pending` as `con.delegation.update` (§3.13, owner rulings R-C3-1..R-C3-4) on the console's next odd
/// stream, with the session's revision as key 6 and the next console `seq`. The code is the `SESSION_ERROR` to close
/// with when it cannot be built or sent.
fn send_update(
    send: &mut SendStream<Bytes>,
    st: &mut RenewSession,
    pending: PendingDelegation,
    reply: Option<oneshot::Sender<Settled>>,
) -> Result<Outstanding, ErrorCode> {
    let mut approval: Vec<ActionGroup> = pending
        .approval
        .iter()
        .filter_map(|a| ActionGroup::from_name(a))
        .collect();
    approval.sort();
    approval.dedup();
    let (Some(proposed), Some(bg), Some(cg), Ok(request_id)) = (
        NonZeroU64::new(pending.proposed),
        NonZeroU64::new(st.binding_generation),
        NonZeroU64::new(st.credential_generation),
        RequestId::generate(&mut entropy()),
    ) else {
        return Err(err::ERR_INTERNAL);
    };
    let (stream, seq) = next_request(st)?;
    let body = DelegationUpdate {
        approval,
        proposed_revision: proposed,
        critical_keys: Vec::new(),
    }
    .encode()
    .map_err(|_| err::ERR_INTERNAL)?;
    let req = ChannelRequest {
        request_id,
        seq,
        target: st.node,
        binding_generation: bg,
        credential_generation: cg,
        delegation_revision: st.delegation_revision,
        // §3.13's fixed group of the op, carried for check 6 only: the card exempts con.delegation.update from check 7
        // by its name (R-C3-1), so this group never authorizes the change
        action_group: ActionGroup::Observe,
        op: ChannelOp::Named(DELEGATION_UPDATE_OP.to_owned()),
        // one key per proposed revision of this binding: the replay after a lost answer carries the same one
        operation_key: Some(format!("con-delegation-g{bg}-r{proposed}")),
        expected_revision: None,
        headers: Vec::new(),
        ttl_ms: DELEGATION_TTL_MS,
        dev: None,
        body: BodyDescriptor::Inline(body),
        critical_keys: Vec::new(),
    };
    let f = req
        .encode()
        .ok()
        .and_then(|b| frame_on(FrameType::Request, 0, stream, &b))
        .ok_or(err::ERR_INTERNAL)?;
    send.send_data(f, false).map_err(|_| err::ERR_INTERNAL)?;
    st.console_stream = stream;
    st.console_seq = seq.get();
    tracing::info!(
        f.node_id = %st.node.to_text(),
        f.delegation_revision = st.delegation_revision,
        f.proposed_revision = pending.proposed,
        "nvcc/1 delegation update sent"
    );
    Ok(Outstanding {
        stream,
        request_id,
        waiting: Waiting::Delegation { pending, reply },
        deadline: Instant::now() + Duration::from_millis(DELEGATION_TTL_MS),
    })
}

/// The console's next stream and `seq`: streams are odd, from 1, strictly increasing; `seq` counts from 1 (§3.9).
fn next_request(st: &RenewSession) -> Result<(u64, NonZeroU64), ErrorCode> {
    let stream = if st.console_stream == 0 {
        1
    } else {
        st.console_stream.checked_add(2).ok_or(err::ERR_INTERNAL)?
    };
    let seq = st
        .console_seq
        .checked_add(1)
        .and_then(NonZeroU64::new)
        .ok_or(err::ERR_INTERNAL)?;
    Ok((stream, seq))
}

/// Sends the `dev.*` call `call` (T6c; nv-stx3's rulings): group `dev`, the call's operation key and inline body (none
/// for a read), key 14 naming this card and the session's binding generation, both TTLs `call.ttl_ms`. The code is the `SESSION_ERROR` to close with
/// when it cannot be built or sent.
fn send_dev(
    send: &mut SendStream<Bytes>,
    st: &mut RenewSession,
    call: &DevCall,
    reply: oneshot::Sender<DevAnswer>,
) -> Result<Outstanding, ErrorCode> {
    let (Some(bg), Some(cg), Ok(request_id)) = (
        NonZeroU64::new(st.binding_generation),
        NonZeroU64::new(st.credential_generation),
        RequestId::generate(&mut entropy()),
    ) else {
        return Err(err::ERR_INTERNAL);
    };
    let (stream, seq) = next_request(st)?;
    let req = ChannelRequest {
        request_id,
        seq,
        target: st.node,
        binding_generation: bg,
        credential_generation: cg,
        delegation_revision: st.delegation_revision,
        action_group: ActionGroup::Dev,
        op: ChannelOp::Named(call.op.to_owned()),
        operation_key: call.operation_key.clone(),
        expected_revision: None,
        headers: Vec::new(),
        ttl_ms: call.ttl_ms,
        dev: Some(DevBinding {
            node_id: st.node,
            binding_generation: bg,
            principal: call.principal,
            dev_session_id: call.dev_session_id,
            development_epoch: call.development_epoch,
            grant_id: None,
            ttl_ms: call.ttl_ms,
        }),
        body: call
            .body
            .clone()
            .map_or(BodyDescriptor::Empty, BodyDescriptor::Inline),
        critical_keys: Vec::new(),
    };
    let f = req
        .encode()
        .ok()
        .and_then(|b| frame_on(FrameType::Request, 0, stream, &b))
        .ok_or(err::ERR_INTERNAL)?;
    send.send_data(f, false).map_err(|_| err::ERR_INTERNAL)?;
    st.console_stream = stream;
    st.console_seq = seq.get();
    tracing::info!(
        f.node_id = %st.node.to_text(),
        f.op = call.op,
        f.development_epoch = call.development_epoch.get(),
        "nvcc/1 dev.* request sent"
    );
    Ok(Outstanding {
        stream,
        request_id,
        waiting: Waiting::Dev { reply },
        deadline: Instant::now() + Duration::from_millis(call.ttl_ms),
    })
}

/// Sends the device's due desired-state receipt as `con.desired_state.put` (T5; SEAM-23 §3.15.3): the record's current
/// revision, signed now by the desired-state key for this session's binding generation, group `observe`, one
/// `operation_key` per (binding generation, revision), ttl [`RECEIPT_TTL_MS`]. `Ok(None)` when nothing is due (the
/// reply is dropped) or the receipt cannot be signed (logged; it stays pending). The code is the `SESSION_ERROR` to
/// close with when the request cannot be built or sent.
fn send_receipt(
    send: &mut SendStream<Bytes>,
    st: &mut RenewSession,
    console: &Console,
    reply: Option<oneshot::Sender<()>>,
) -> Result<Option<Outstanding>, ErrorCode> {
    let node = st.node.to_text();
    let due = console.store.read(|e| {
        e.device(&node)
            .filter(|d| {
                super::desired::receipt_due(d) && d.binding_generation == st.binding_generation
            })
            .cloned()
    });
    let Ok(Some(d)) = due else {
        return Ok(None);
    };
    let signed = super::desired::receipt_for(
        &d,
        console.store.identity().console_id,
        console.wall_ms(),
        |r| console.issuer.sign_receipt(r),
    );
    let (revision, receipt) = match signed {
        Ok(Some(s)) => s,
        Ok(None) => return Ok(None),
        Err(_) => {
            tracing::warn!(f.node_id = %node, "nvcc/1 desired-state receipt not signed; it stays pending");
            return Ok(None);
        }
    };
    let (Some(bg), Some(cg), Ok(request_id)) = (
        NonZeroU64::new(st.binding_generation),
        NonZeroU64::new(st.credential_generation),
        RequestId::generate(&mut entropy()),
    ) else {
        return Err(err::ERR_INTERNAL);
    };
    let body = DesiredStatePut {
        receipt,
        critical_keys: Vec::new(),
    }
    .encode()
    .map_err(|_| err::ERR_INTERNAL)?;
    let (stream, seq) = next_request(st)?;
    let req = ChannelRequest {
        request_id,
        seq,
        target: st.node,
        binding_generation: bg,
        credential_generation: cg,
        delegation_revision: st.delegation_revision,
        // §3.13's fixed group of the op: the card checks it (6) and needs it delegated (7)
        action_group: ActionGroup::Observe,
        op: ChannelOp::Named(DESIRED_STATE_PUT_OP.to_owned()),
        operation_key: Some(format!("con-desired-g{bg}-r{revision}")),
        expected_revision: None,
        headers: Vec::new(),
        ttl_ms: RECEIPT_TTL_MS,
        dev: None,
        body: BodyDescriptor::Inline(body),
        critical_keys: Vec::new(),
    };
    let f = req
        .encode()
        .ok()
        .and_then(|b| frame_on(FrameType::Request, 0, stream, &b))
        .ok_or(err::ERR_INTERNAL)?;
    send.send_data(f, false).map_err(|_| err::ERR_INTERNAL)?;
    st.console_stream = stream;
    st.console_seq = seq.get();
    tracing::info!(
        f.node_id = %node,
        f.binding_generation = st.binding_generation,
        f.revision = revision,
        "nvcc/1 desired-state receipt sent"
    );
    Ok(Some(Outstanding {
        stream,
        request_id,
        waiting: Waiting::Receipt { revision, reply },
        deadline: Instant::now() + Duration::from_millis(RECEIPT_TTL_MS),
    }))
}

/// The card's RESPONSE to the receipt of `revision`, stored when that revision is still the current one at this
/// session's binding generation: 200 is `delivered`, a refusal `refused` with its code. `ERR_OUTCOME_UNKNOWN` (SEAM-20
/// INV-ERR-13) and a failed store write leave it pending. `None` when it is not a well-formed answer to `request_id`
/// (`SESSION_ERROR`).
fn on_receipt_response(
    st: &RenewSession,
    request_id: RequestId,
    revision: u64,
    body: &[u8],
    console: &Console,
) -> Option<()> {
    let resp = ChannelResponse::decode(body).ok()?;
    if resp.request_id != request_id {
        return None;
    }
    let (state, code) = match (resp.http_status, &resp.error) {
        (200, None) => (ReceiptState::Delivered, None),
        (s, Some(e)) if s >= 400 => {
            let code = ErrorCode::from_wire(e.code)?;
            if code == err::ERR_OUTCOME_UNKNOWN {
                tracing::warn!(f.node_id = %st.node.to_text(), f.revision = revision, "nvcc/1 desired-state receipt outcome unknown; it stays pending");
                return Some(());
            }
            (ReceiptState::Refused, Some(code))
        }
        _ => return None,
    };
    let node = st.node.to_text();
    let name = code.map(|c| {
        registry::lookup(c).map_or_else(|| format!("{:#010x}", c.get()), |e| e.name().to_owned())
    });
    let r = console.store.transact(|e| {
        let Some(d) = e.device(&node) else {
            return Ok::<_, ()>((Vec::new(), ()));
        };
        // only the revision this request carried, at this session's binding generation
        if d.desired.as_ref().map(|s| s.revision) != Some(revision)
            || d.binding_generation != st.binding_generation
        {
            return Ok((Vec::new(), ()));
        }
        let mut next = d.clone();
        next.desired_receipt = Some(DesiredReceipt {
            revision,
            binding_generation: st.binding_generation,
            state,
            code: name.clone(),
        });
        Ok((vec![Rec::Device(next)], ()))
    });
    if r.is_err() {
        tracing::warn!(f.node_id = %node, f.revision = revision, "nvcc/1 desired-state receipt answer not stored; it stays pending");
        return Some(());
    }
    tracing::info!(
        f.node_id = %node,
        f.revision = revision,
        f.outcome = ?state,
        f.code = name.as_deref().unwrap_or("-"),
        "nvcc/1 desired-state receipt settled"
    );
    Some(())
}

/// The card's RESPONSE to a `dev.*` read: the 200's inline body or the refusal's code; `None` when it is not a
/// well-formed answer to `request_id` (`SESSION_ERROR`).
fn dev_answer(request_id: RequestId, body: &[u8]) -> Option<DevAnswer> {
    let resp = ChannelResponse::decode(body).ok()?;
    if resp.request_id != request_id {
        return None;
    }
    match (resp.http_status, &resp.error, resp.body) {
        (200, None, BodyDescriptor::Inline(b)) => Some(Ok(b)),
        (s, Some(e), _) if s >= 400 => Some(Err(ErrorCode::from_wire(e.code)?)),
        _ => None,
    }
}

/// The card's RESPONSE to the outstanding update, settled in the record (R-C3-2, R-C3-9): `None` when it is not a
/// well-formed answer to that request (`SESSION_ERROR`, the change stays pending).
fn on_response(
    st: &mut RenewSession,
    request_id: RequestId,
    pending: &PendingDelegation,
    body: &[u8],
    console: &Console,
) -> Option<Settled> {
    let resp = ChannelResponse::decode(body).ok()?;
    if resp.request_id != request_id {
        return None;
    }
    let (settled, effective) = match (resp.http_status, &resp.error, &resp.body) {
        (200, None, BodyDescriptor::Inline(b)) => {
            let a = DelegationAnswer::decode(b).ok()?;
            // the card applies at most the approval, at exactly the proposed revision (R-C3-1, R-C3-4)
            if a.delegation_revision.get() != pending.proposed
                || !a
                    .effective
                    .iter()
                    .all(|g| pending.approval.iter().any(|x| x == g.name()))
            {
                return None;
            }
            let names = a.effective.iter().map(|g| g.name().to_owned()).collect();
            (Settled::Applied, Some(names))
        }
        (s, Some(e), _) if s >= 400 => {
            let code = ErrorCode::from_wire(e.code)?;
            // SEAM-20 INV-ERR-13: an outcome the card could not confirm is not a refusal. Nor is a stale refusal of a
            // first send (key 6 the stored revision): the card may hold the change already, applied from an older
            // session whose answer was lost (#1244 review M2), so the change stays pending, the session closes and
            // the next HELLO's revision settles it. A stale refusal of the replay (key 6 = proposed) proves the card
            // holds another set at that revision: refused.
            let ambiguous =
                code == con::CON_BINDING_STALE && st.delegation_revision != pending.proposed;
            if code == err::ERR_OUTCOME_UNKNOWN || ambiguous {
                (Settled::Unknown, None)
            } else {
                (Settled::Refused(code), None)
            }
        }
        _ => return None,
    };
    if settled == Settled::Unknown {
        return Some(settled);
    }
    let node = st.node.to_text();
    let r = console.store.transact(|e| {
        let Some(d) = e.device(&node) else {
            return Ok::<_, ()>((Vec::new(), ()));
        };
        // only the change this request carried is settled
        if d.pending_delegation.as_ref() != Some(pending) {
            return Ok((Vec::new(), ()));
        }
        let mut next = d.clone();
        next.pending_delegation = None;
        if let Some(names) = &effective {
            next.delegated_actions.clone_from(names);
            next.delegation_revision = pending.proposed;
        }
        Ok((vec![Rec::Device(next)], ()))
    });
    if r.is_err() {
        tracing::warn!(f.node_id = %node, "nvcc/1 delegation answer not stored; it stays pending");
        return Some(Settled::Unknown);
    }
    if settled == Settled::Applied {
        st.delegation_revision = pending.proposed;
    }
    tracing::info!(
        f.node_id = %node,
        f.proposed_revision = pending.proposed,
        f.outcome = ?settled,
        "nvcc/1 delegation update settled"
    );
    Some(settled)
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
    /// The delegation revision the card holds: its HELLO's (the stored one, or a pending change's proposed one the
    /// replay settles), then each applied update's (R-C3-9). Renewal needs it equal to the stored one.
    delegation_revision: u64,
    /// The console's last stream ID (odd; 0 before its first REQUEST) and `seq`.
    console_stream: u64,
    console_seq: u64,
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
            // R-C3-2: a session whose HELLO claimed a pending revision renews only once the replay's answer is stored
            && st.delegation_revision == d.delegation_revision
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
        // the batch may be durable (RN-5 replays it by operation key) and the response codec carries no reconcile: the
        // session closes with no answer, never a definite failure (SEAM-20 INV-ERR-13)
        Err(TxnError::Store(nv_stx_auth::local::StoreError::OutcomeUnknown)) => {
            Err(Violation(err::ERR_OUTCOME_UNKNOWN))
        }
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
            pending_delegation: None,
            desired: None,
            desired_receipt: None,
            desired_state_revision_seen: None,
            observed_roles: Vec::new(),
            role_assignment: false,
            roles_as_of_unix_ms: None,
            key_epoch: 1,
        };
        // the redeemed authorization the device came from, as a consuming redeem leaves it; it requested every action
        // group, so these channel tests may delegate any set (the PATCH ceiling reads `requested_actions` from it)
        let a = crate::store::DeviceAuthorization {
            id: d.device_authorization_id.clone(),
            node_id: d.node_id.clone(),
            mk_spki_hex: d.mk_spki_hex.clone(),
            request_nonce_hex: String::new(),
            binding_generation: g,
            fingerprint: d.fingerprint.clone(),
            requested_actions: ActionGroup::ALL
                .iter()
                .map(|x| x.name().to_owned())
                .collect(),
            user_code: String::new(),
            device_code_sha256_hex: String::new(),
            created_unix_ms: d.registered_unix_ms,
            expires_unix_ms: d.registered_unix_ms,
            state: crate::store::AuthState::Redeemed,
            delegated_actions: d.delegated_actions.clone(),
            approved_by: None,
            failed_approvals: 0,
            last_poll_seq: 0,
            last_poll_unix_ms: 0,
            slow_downs: 0,
            redeemed_unix_ms: Some(d.registered_unix_ms),
            reauthorization: false,
            recovery: false,
            key_epoch: 1,
            approved_as_recovery: false,
            source_key_hex: None,
        };
        self.store
            .transact(|_| Ok::<_, ()>((vec![Rec::Authorization(a), Rec::Device(d)], ())))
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
