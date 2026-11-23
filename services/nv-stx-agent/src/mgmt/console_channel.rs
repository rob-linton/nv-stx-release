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
//! - **Bounded output.** The card never buffers more than [`OUTGOING_LIMIT`] past the stream's send capacity. A
//!   session frame (HELLO, PING, PONG, GOAWAY, SESSION_ERROR) and a card REQUEST are small and queued at once, counted
//!   against that limit; past it the session closes `backpressure` and reconnects. A RESPONSE can be as large as the
//!   max frame body (a `dev.dumps.fetch` chunk is about 61.5 KB, close to h2's default 65,535-byte window, and the
//!   largest frame is larger than that window), so it waits for the console's window (h2 `poll_capacity`) and goes
//!   out in pieces as window is granted, never past the capacity; the console reassembles frames from the byte
//!   stream. A console that grants no window for 3 × the heartbeat (the dead-console bound) while a RESPONSE waits
//!   closes the session `backpressure` too. The close's warn carries the frame's type and size, the capacity, the
//!   bytes still queued and how long the frame waited.
//! - **View** (R-C8): [`ChannelState`] says whether a session is up, in memory only.
//! - **Renewal** (S1.9 C2c; SEAM-23 §3.6.1; owner rulings RN-2, RN-3, RN-7). Inside a live session after HELLO_ACK the
//!   card renews its credential when the card's clock reaches notBefore + lifetime × f of the current leaf, f drawn once
//!   per binding generation from U(0.4, 0.6) ([`Renewal`]); a test-only override ([`ChannelTiming::renew_below`])
//!   renews at once below a credential generation. The REQUEST goes on the session's next even stream (from 2, seq
//!   from 1), `con.credential.renew` with key 6 = the binding's `delegation_revision`, key 9 = `renew_operation_key`
//!   and `pop_sig` signed by `MK` in the key store over `renew_digest` of the HELLO_ACK's session and nonce. The
//!   RESPONSE is awaited for `RENEW_TTL_MS`. A 200 goes to [`RenewStore::install`]; once that is durable the card sends
//!   `GOAWAY(CON_SESSION_SUPERSEDED)` and reconnects at once, and the task re-reads the binding (the new credential)
//!   before every attempt. A refusal or a refused install is one warn with its cause and retries at the next session
//!   or after 10 % of the remaining lifetime, whichever is sooner. No RESPONSE within `RENEW_TTL_MS` is one warn
//!   (cause `timeout`), then `GOAWAY(ERR_DEADLINE_EXCEEDED)` and close ([`Close::RenewTimeout`], `renew_timeout`): the
//!   task reconnects with the normal backoff and the next session renews at once (the RN-5 retry; C2d ruling). After
//!   an install, no renewal is due before `max(0.4 × lifetime, 3600 s)` (#1187 MED-2).
//!
//! Logs: one info when a session is up (its session ID), one warn per close with its cause, one warn per failed
//! renewal with its cause; never a key, a nonce, a signature or a certificate.

use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use bytes::Bytes;
use h2::{RecvStream, SendStream};
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::binding::ConsoleRole;
use nv_stx_console_proto::cbor::BodyError;
use nv_stx_console_proto::envelope::{
    BINDING_RELEASED_OP, BindingReleased, BodyDescriptor, ChannelOp, ChannelRequest,
    ChannelResponse, RENEW_OP, RENEW_TTL_MS, ReleaseReason, RenewRequest, RenewResponse,
};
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
use nv_stx_identity::cert::{renew_digest, renew_operation_key};
use nv_stx_identity::node::MK_KEY_NAME;
use nv_stx_identity::tls::console::{
    CONSOLE_CHANNEL_ALPN, ConsolePin, console_channel_client_config,
};
use nv_stx_identity::tls::mgmt::KeyStoreTlsKey;
use nv_stx_kernel::ids::{self, Agent};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{ConsoleBindingId, ConsoleId, NodeId, RequestId, RequestKind};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use super::console::delegation::{
    ConsoleOp, SessionAuth, answered, receipt_accepted, refusal, update_delegation,
};
use super::console::desired::accept_receipt;
use super::console::dev;
use super::console::dispatch;
use super::console::renew::{ConsoleRevoked, RenewStore};
use super::console_contact::{self, CONNECT_TIMEOUT, Origin, REGISTERED_DEVICES_PATH};
use super::listener::OsEntropy;
use super::package::PackageHost;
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
/// How long a released session waits for the console to end its side after `con.binding.released` and `GOAWAY` (below
/// the unregister's own wait for the task, `console::RELEASE_WAIT`, 2 s; a bound of this host's, not a contract value).
const RELEASE_DRAIN: Duration = Duration::from_secs(1);
/// The features the card offers: `channel.core`, and `channel.dev` (WP-D1-01 T6a), which a session may use only when the
/// console enables it in HELLO_ACK key 12 (nv-stx3's ruling, 8 November 2026), and `channel.desired-state-receipt`
/// (WP-D1-01 T5, SEAM-23 §3.15.3), negotiated the same way: `con.desired_state.put` is served only on a session whose
/// HELLO_ACK enabled it.
pub(crate) const SUPPORTED: FeatureSet = FeatureSet::EMPTY
    .with(feature::CHANNEL_CORE)
    .with(feature::CHANNEL_DEV)
    .with(feature::CHANNEL_DESIRED_STATE_RECEIPT);

/// The reconnect backoff (R-C7); tests inject short ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChannelTiming {
    /// The first wait after a failed attempt.
    pub(crate) backoff_base: Duration,
    /// The longest wait.
    pub(crate) backoff_cap: Duration,
    /// Test-only override of the RN-7 schedule: renew at once in every session while the binding's credential
    /// generation is below this value. Always `None` in production.
    pub(crate) renew_below: Option<NonZeroU64>,
}

impl ChannelTiming {
    /// Production: 1 s doubling to 60 s; the RN-7 schedule.
    pub(crate) const PRODUCTION: Self = Self {
        backoff_base: Duration::from_secs(1),
        backoff_cap: Duration::from_secs(60),
        renew_below: None,
    };
}

/// RN-7: f of the schedule is drawn from U(0.4, 0.6), in thousandths.
const FRACTION_PM: (u64, u64) = (400, 600);
/// The longest single wait for a renewal point; a later one is re-computed after it.
const MAX_RENEW_WAIT_S: u64 = 86_400;
/// The shortest interval between a renewal this task installed and its next one, in thousandths of the lifetime
/// (RN-7's lower bound of f). A renewal point already in the past (a card clock ahead of the console's, a leaf shorter
/// than the profile's lifetime) can then never renew again at once in a loop (C2c review HIGH-2).
const MIN_RENEW_INTERVAL_PM: u64 = FRACTION_PM.0;
/// The absolute lower bound of that interval, seconds (#1187 MED-2): a very short leaf never renews in a tight loop.
const MIN_RENEW_FLOOR_S: u64 = 3_600;

/// The anti-loop floor after an install, seconds: `max(0.4 × lifetime, MIN_RENEW_FLOOR_S)` of a leaf valid over
/// `[not_before, not_after]`.
fn install_floor_s(not_before: u64, not_after: u64) -> u64 {
    lifetime_share_s(not_before, not_after, MIN_RENEW_INTERVAL_PM).max(MIN_RENEW_FLOOR_S)
}

/// RN-7: the renewal point of a leaf valid over `[not_before, not_after]` (Unix s, read from the leaf itself by
/// `mgmt_credential_validity`): notBefore + lifetime × f, f in thousandths.
pub(crate) fn scheduled_renewal_s(not_before: u64, not_after: u64, fraction_pm: u64) -> u64 {
    not_before.saturating_add(lifetime_share_s(not_before, not_after, fraction_pm))
}

/// `share_pm` thousandths of the lifetime of a leaf valid over `[not_before, not_after]`.
fn lifetime_share_s(not_before: u64, not_after: u64, share_pm: u64) -> u64 {
    not_after
        .saturating_sub(not_before)
        .saturating_mul(share_pm)
        / 1000
}

/// RN-7: after a failure at `now_s`, the in-session retry point: 10 % of the remaining lifetime later.
pub(crate) fn retry_after_failure_s(not_after: u64, now_s: u64) -> u64 {
    now_s.saturating_add(not_after.saturating_sub(now_s) / 10)
}

/// RN-7's renewal state of one channel task, that is of one binding generation: the fraction drawn for it, the test
/// override and the retry point after a failure.
pub(crate) struct Renewal {
    store: Arc<RenewStore>,
    renew_below: Option<NonZeroU64>,
    /// f in thousandths, drawn once.
    fraction_pm: u64,
    /// Set by a failure: the next session renews at once, and this session retries at this time (Unix s).
    retry_at_s: Option<u64>,
    /// When this task last installed a renewed credential (Unix s): no renewal is due before
    /// [`MIN_RENEW_INTERVAL_PM`] of the lifetime after it.
    installed_at_s: Option<u64>,
}

impl Renewal {
    fn new(store: Arc<RenewStore>, timing: ChannelTiming) -> Self {
        let span = FRACTION_PM
            .1
            .saturating_sub(FRACTION_PM.0)
            .saturating_add(1);
        Self {
            store,
            renew_below: timing.renew_below,
            fraction_pm: FRACTION_PM.0.saturating_add(jitter() % span),
            retry_at_s: None,
            installed_at_s: None,
        }
    }

    /// A renewed credential was installed now: no retry is pending, and the next renewal waits at least
    /// [`MIN_RENEW_INTERVAL_PM`] of the lifetime.
    fn installed(&mut self) {
        self.retry_at_s = None;
        self.installed_at_s = Some(self.now_s());
    }

    /// Whether a renewal is due at `now_s`. The renewal timer firing is not enough: its wait is capped at
    /// [`MAX_RENEW_WAIT_S`], so a later point is only re-armed (C2c review HIGH-1).
    pub(crate) fn renew_now(&self, t: &ChannelTarget, now_s: u64, failed_here: bool) -> bool {
        now_s >= self.due_s(t, now_s, failed_here)
    }

    fn now_s(&self) -> u64 {
        self.store.now_unix_ms() / 1000
    }

    /// When to renew `t`'s credential (Unix s) at `now_s`: after a failure in this session its retry point; at once
    /// under the test override or after a failure in an earlier session; else the RN-7 schedule.
    pub(crate) fn due_s(&self, t: &ChannelTarget, now_s: u64, failed_here: bool) -> u64 {
        let scheduled = scheduled_renewal_s(
            t.credential_not_before,
            t.credential_not_after,
            self.fraction_pm,
        );
        let forced = self
            .renew_below
            .is_some_and(|n| t.credential_generation < n);
        let due = if failed_here {
            self.retry_at_s.unwrap_or(scheduled)
        } else if forced || self.retry_at_s.is_some() {
            now_s
        } else {
            scheduled
        };
        // C2c review HIGH-2, #1187 MED-2: never sooner than the floor after this task's last install
        match self.installed_at_s {
            Some(at) => due.max(at.saturating_add(install_floor_s(
                t.credential_not_before,
                t.credential_not_after,
            ))),
            None => due,
        }
    }

    /// The instant of [`Renewal::due_s`], at most [`MAX_RENEW_WAIT_S`] ahead.
    fn wake(&self, t: &ChannelTarget, failed_here: bool) -> Instant {
        let now_s = self.now_s();
        let wait = self
            .due_s(t, now_s, failed_here)
            .saturating_sub(now_s)
            .min(MAX_RENEW_WAIT_S);
        Instant::now() + Duration::from_secs(wait)
    }

    /// One failed renewal: one warn with its cause, and the retry point.
    fn failed(&mut self, t: &ChannelTarget, cause: &str, code: u32) {
        let now_s = self.now_s();
        self.retry_at_s = Some(retry_after_failure_s(t.credential_not_after, now_s));
        tracing::warn!(
            binding_id = %t.binding_id.to_text(),
            binding_generation = t.g.get(),
            credential_generation = t.credential_generation.get(),
            cause,
            code,
            "nvcc/1 credential renewal failed; retried at the next session or after 10 % of the remaining lifetime"
        );
    }
}

/// The renewal REQUEST of `t` in the session of `ack`, request `seq` (RN-2, RN-3): its request ID and envelope bytes,
/// or `None` when the key store cannot sign, no request ID can be drawn or nothing encodes.
fn renew_request(
    t: &ChannelTarget,
    ack: &HelloAck,
    seq: NonZeroU64,
    keys: &Keys,
) -> Option<(RequestId, Vec<u8>)> {
    let digest = renew_digest(
        t.node_id.as_bytes(),
        ack.session_id.as_bytes(),
        &ack.renew_nonce,
        t.credential_generation.get(),
    );
    // SEAM-13 INV-ID-14: MK signs inside the key store; the private key never leaves it
    let pop_sig = keys.sign(MK_KEY_NAME, &digest).ok()?;
    let body = RenewRequest {
        binding_generation: t.g,
        credential_generation: t.credential_generation,
        key_epoch: t.key_epoch,
        renew_nonce: ack.renew_nonce,
        pop_sig,
        critical_keys: Vec::new(),
    }
    .encode()
    .ok()?;
    // the rq kind comes through the kernel minter (the agent's own [mint.kinds] do not include it)
    let request_id = ids::mint::<Agent, RequestKind>(&mut OsEntropy(SystemRandom::new())).ok()?;
    let req = ChannelRequest {
        request_id,
        seq,
        target: t.node_id,
        binding_generation: t.g,
        credential_generation: t.credential_generation,
        delegation_revision: t.delegation_revision,
        // RN-2: key 7 is Observe; for a card-originated con.* name the session itself is the authority
        action_group: ActionGroup::Observe,
        op: ChannelOp::Named(RENEW_OP.to_owned()),
        operation_key: Some(renew_operation_key(
            &t.binding_id,
            t.credential_generation.get(),
        )),
        expected_revision: None,
        headers: Vec::new(),
        ttl_ms: RENEW_TTL_MS,
        dev: None,
        body: BodyDescriptor::Inline(body),
        critical_keys: Vec::new(),
    };
    Some((request_id, req.encode().ok()?))
}

/// The `con.binding.released` REQUEST of `t` for `reason`, request `seq` (SEAM-23 §3.13: a card-originated
/// `ChannelOp::Named`, body `{1: reason}`), or `None` when no request ID can be drawn or nothing encodes.
fn released_request(t: &ChannelTarget, seq: NonZeroU64, reason: ReleaseReason) -> Option<Vec<u8>> {
    let body = BindingReleased {
        reason,
        critical_keys: Vec::new(),
    }
    .encode()
    .ok()?;
    let request_id = ids::mint::<Agent, RequestKind>(&mut OsEntropy(SystemRandom::new())).ok()?;
    ChannelRequest {
        request_id,
        seq,
        target: t.node_id,
        binding_generation: t.g,
        credential_generation: t.credential_generation,
        delegation_revision: t.delegation_revision,
        // as RN-2: key 7 is Observe; for a card-originated con.* name the session itself is the authority
        action_group: ActionGroup::Observe,
        op: ChannelOp::Named(BINDING_RELEASED_OP.to_owned()),
        // a notice, sent once and never retried: no idempotency key
        operation_key: None,
        expected_revision: None,
        headers: Vec::new(),
        ttl_ms: RENEW_TTL_MS,
        dev: None,
        body: BodyDescriptor::Inline(body),
        critical_keys: Vec::new(),
    }
    .encode()
    .ok()
}

/// What a RESPONSE to the renewal `request_id` of `t` came to: the installed generation, or the failure's cause and
/// code (0 for none).
fn renew_outcome(
    body: &[u8],
    request_id: RequestId,
    t: &ChannelTarget,
    store: &RenewStore,
) -> Result<NonZeroU64, (&'static str, u32)> {
    let r = ChannelResponse::decode(body).map_err(|_| ("response_malformed", 0))?;
    if r.request_id != request_id {
        return Err(("response_request_id", 0));
    }
    if let Some(e) = r.error.as_ref() {
        let name = ErrorCode::from_wire(e.code)
            .and_then(ErrorCode::name)
            .unwrap_or("refused");
        return Err((name, e.code));
    }
    if r.http_status != 200 {
        return Err(("refused", u32::from(r.http_status)));
    }
    let renewed = RenewResponse::decode(r.body.bytes()).map_err(|_| ("body_malformed", 0))?;
    store
        .install(t.binding_id, t.credential_generation, &renewed)
        .map_err(|e| (e.cause(), 0))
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
    /// Set once, after the binding left `active` durably (SEAM-23 §3.13): the session sends `con.binding.released`
    /// with this reason, then closes, and the task never dials again.
    release: Mutex<Option<ReleaseReason>>,
    /// Wakes the session to send that notice.
    release_wake: tokio::sync::Notify,
    /// How many connections the task has started (TCP dials), for the tests' redial counts.
    dials: AtomicU64,
    /// How many sessions ended because the h2 connection ended first (instrumentation, S5.16 task 5).
    conn_ended: AtomicU64,
}

impl ChannelState {
    pub(crate) fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    /// Asks the task to send `con.binding.released` (`reason`) in its session, if one is up, and then to end.
    pub(crate) fn release(&self, reason: ReleaseReason) {
        *self
            .release
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reason);
        // a stored permit: a session that is between two selects still sees it
        self.release_wake.notify_one();
    }

    /// The reason of a requested release, if any.
    fn released(&self) -> Option<ReleaseReason> {
        *self
            .release
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set(&self, up: bool) {
        self.connected.store(up, Ordering::SeqCst);
    }

    /// How many connections the task has started.
    #[cfg(test)]
    pub(crate) fn dials(&self) -> u64 {
        self.dials.load(Ordering::SeqCst)
    }

    /// How many sessions ended because the h2 connection ended first.
    #[cfg(test)]
    pub(crate) fn conn_ended(&self) -> u64 {
        self.conn_ended.load(Ordering::SeqCst)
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
    /// The leaf's own `notBefore`, Unix seconds (RN-7's schedule; read from key 9's leaf, not stored).
    pub(crate) credential_not_before: u64,
    /// Key 10: the leaf's `notAfter`, Unix seconds (RN-7's schedule).
    pub(crate) credential_not_after: u64,
    /// Key 13.
    pub(crate) delegation_revision: u64,
    /// Key 11: the effective delegated set, strictly ascending (SEAM-23 §3.12 check 7).
    pub(crate) delegated_actions: Vec<ActionGroup>,
    /// Key 21 (§3.12 check 3).
    pub(crate) revoked_credential_floor: Option<u64>,
    /// Key 19's revision: the last accepted desired-state receipt, reported as HELLO key 24 (§3.15.3).
    pub(crate) desired_state_revision_seen: Option<u64>,
    /// Key 8.
    pub(crate) key_epoch: u64,
    /// Key 9: `[leaf, CA]` DER.
    pub(crate) chain: Vec<CertificateDer<'static>>,
    /// The journal's last seq when the channel started.
    pub(crate) journal_high_seq: u64,
    /// `0x8021` key 16: the role of the console this card bound (WP-D1-01 T6c). A HELLO_ACK claiming another is
    /// refused, and only a `pdk` binding's sessions serve `dev.*`.
    pub(crate) console_role: ConsoleRole,
    /// HELLO key 12: the node's mode, read from the agent's development-mode state before every attempt
    /// (WP-D1-01 T6a); `Production` when the agent has none.
    pub(crate) mode: ModeCode,
    /// HELLO key 13: the node's development epoch, read with `mode` (1 = never entered).
    pub(crate) development_epoch: NonZeroU64,
    /// HELLO key 15: the running core's measured artifact digest, all zero while it is unknown (WP-D1-03 T6a), read
    /// from the packages store before every attempt.
    pub(crate) loaded_core: [u8; 32],
    /// HELLO key 16: the journal's `core_generation` (+1 per completed core upgrade), read with `loaded_core`.
    pub(crate) core_generation: u64,
    /// HELLO key 20.2: whether the data stack's role units are up (`data_stack::data_ready`), sampled before every
    /// attempt (WP-D1-04 task 3); false until the first sample.
    pub(crate) data_ready: bool,
}

/// The HELLO mode code of a SEAM-19 §3.21 node mode (the same codes, SEAM-23 §3.10.1 key 12).
pub(crate) const fn mode_code(m: nv_stx_config::devmode::NodeMode) -> ModeCode {
    use nv_stx_config::devmode::NodeMode;
    match m {
        NodeMode::Production => ModeCode::Production,
        NodeMode::EnteringDevelopment => ModeCode::EnteringDevelopment,
        NodeMode::Development => ModeCode::Development,
        NodeMode::Disabling => ModeCode::Disabling,
        NodeMode::ProductionIneligible => ModeCode::ProductionIneligible,
    }
}

/// `t` with the node's current mode and epoch from `devmode` (unchanged without one).
fn with_mode(mut t: ChannelTarget, devmode: Option<&crate::devmode::DevMode>) -> ChannelTarget {
    if let Some(d) = devmode {
        (t.mode, t.development_epoch) = mode_now(d);
    }
    t
}

/// `t` with the core's facts from `packages` (unchanged without a store; a `core_generation` that cannot be read keeps
/// the last one, logged).
fn with_core(mut t: ChannelTarget, packages: Option<&PackageHost>) -> ChannelTarget {
    if let Some(p) = packages {
        let (loaded, generation) = p.core_facts();
        t.loaded_core = loaded;
        match generation {
            Some(g) => t.core_generation = g,
            None => tracing::warn!(
                core_generation = t.core_generation,
                "nvcc/1 HELLO: the journal's core_generation cannot be read; the last one is reported"
            ),
        }
    }
    t
}

/// The node's mode and development epoch as `devmode` holds them now.
fn mode_now(d: &crate::devmode::DevMode) -> (ModeCode, NonZeroU64) {
    hello_mode(d.state())
}

/// The HELLO keys 12-13 of state `s`.
fn hello_mode(s: crate::devmode::ModeState) -> (ModeCode, NonZeroU64) {
    (
        mode_code(s.mode),
        NonZeroU64::new(s.epoch.get()).unwrap_or(NonZeroU64::MIN),
    )
}

/// S2.4 (EX-D1-02), the reconnect guard: whether a session that ended [`Close::ModeChanged`] after a HELLO that sent
/// `sent` reconnects at once. Only when the node's mode and epoch `now` differ from `sent`, so every immediate
/// reconnect carries a new (mode, epoch) in its HELLO: at most one per durable transition (the mode watch coalesces
/// transitions faster than a session, and each enable or disable moves the epoch on), never a loop on an unchanged
/// value. Any other case takes the R-C7 backoff.
fn mode_reconnect_now(sent: (ModeCode, NonZeroU64), now: Option<(ModeCode, NonZeroU64)>) -> bool {
    now.is_some_and(|n| n != sent)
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
    /// S5.16 task 5: the console refused the channel open `409` with the problem's `detail_code`
    /// `CON_CREDENTIAL_REVOKED` (SEAM-23 §3.6.2: it revoked this credential while the card was away).
    RefusedRevoked,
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
    /// The console stopped reading: a frame queued past [`OUTGOING_LIMIT`], or a RESPONSE got no window for its
    /// bound; what was queued then.
    Backpressure(Backlog),
    /// A renewed credential is durable: the card closed with `GOAWAY` to reconnect with it at once (RN-7 step 4).
    Renewed,
    /// The renewal in flight had no RESPONSE within `RENEW_TTL_MS`: the card closed with `GOAWAY`; the task reconnects
    /// with the normal backoff and the next session renews at once (the RN-5 retry).
    RenewTimeout,
    /// The binding left `active` locally: the card sent `con.binding.released` and `GOAWAY(CON_BINDING_STALE)`, or had
    /// no session to send them in; the task ends (SEAM-23 §3.7.3, §3.13).
    Released,
    /// WP-D1-04 task 3 (M2): the data stack's sample changed from what this session's HELLO sent; the card closed with
    /// `GOAWAY` and reconnects at once, so the next HELLO carries the new key 20.2.
    DataStack,
    /// S2.4 (EX-D1-02): a durable development enable or disable moved the node's mode or epoch from what this
    /// session's HELLO sent (keys 12-13); the card closed with `GOAWAY` and reconnects at once, so the console fences
    /// the sessions pinned at the old epoch on the next HELLO (SEAM-23 §3.20.1).
    ModeChanged,
    /// Row 26r3 attempt 6 (MAJOR): the running core's facts (HELLO keys 15-16: the loaded digest, the journal's
    /// `core_generation`) moved from what this session's HELLO sent, as a core upgrade that completes inside the session
    /// does; the card closed with `GOAWAY` and reconnects at once, so the console plans the next upgrade from the new
    /// generation (its `expected_core_generation` is the live HELLO's key 16), never the stale one.
    CoreChanged,
    /// S3.11 (`dev-failpoints` only): `con.channel.drop_mid_op` fired on an install or update request the route had
    /// served; the card reset the stream with no RESPONSE and reconnects with the normal backoff.
    #[cfg(feature = "dev-failpoints")]
    FaultDropped,
}

/// What the card had queued when it closed `backpressure` (the close's warn logs it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Backlog {
    /// The frame that did not fit.
    pub(crate) frame_type: FrameType,
    /// Its size, header included.
    pub(crate) frame_len: usize,
    /// The stream's send capacity at the close.
    pub(crate) capacity: usize,
    /// Bytes queued past the capacity (a session frame), or the RESPONSE's bytes not yet handed to h2.
    pub(crate) queued: usize,
    /// How long the RESPONSE waited for window (0 for a session frame, which never waits).
    pub(crate) waited_ms: u64,
}

/// Row 26r3 attempt 6: whether the node's core facts `now` (as [`PackageHost::core_facts`] reads them) differ from the
/// `sent` HELLO's keys 15-16. An unreadable generation (`None`) is no change: the HELLO keeps reporting the last one.
fn core_differs(sent: ([u8; 32], u64), now: ([u8; 32], Option<u64>)) -> bool {
    now.0 != sent.0 || now.1.is_some_and(|g| g != sent.1)
}

impl Close {
    fn cause(self) -> &'static str {
        match self {
            Close::Config => "config",
            Close::Connect => "connect",
            Close::Tls(_) => "tls",
            Close::H2 => "h2",
            Close::Refused(_) => "refused",
            Close::RefusedRevoked => "refused_credential_revoked",
            Close::Ended => "ended",
            Close::Silent => "silent",
            Close::GoAway(_) => "goaway",
            Close::SessionError(_) => "session_error",
            Close::Sent(_) => "card_session_error",
            Close::Backpressure(_) => "backpressure",
            Close::Renewed => "renewed",
            Close::RenewTimeout => "renew_timeout",
            Close::Released => "released",
            Close::DataStack => "data_stack_changed",
            Close::ModeChanged => "mode_changed",
            Close::CoreChanged => "core_changed",
            #[cfg(feature = "dev-failpoints")]
            Close::FaultDropped => "fault_drop_mid_op",
        }
    }

    /// The code or status the close carries (0 for none).
    fn code(self) -> u32 {
        match self {
            Close::Tls(c) | Close::Sent(c) => c.get(),
            Close::Refused(s) => u32::from(s),
            Close::GoAway(c) | Close::SessionError(c) => c,
            Close::RefusedRevoked => con::CON_CREDENTIAL_REVOKED.get(),
            _ => 0,
        }
    }

    /// Whether the console revoked the session's credential (SEAM-23 §3.6.2): its `SESSION_ERROR(CON_CREDENTIAL_REVOKED)`
    /// or a channel open refused with that code. Every other close (`CON_BINDING_STALE` included, a transport loss, a
    /// `GOAWAY`) is not, and keeps the binding and the backoff.
    pub(crate) fn console_revoked(self) -> bool {
        matches!(self, Close::RefusedRevoked)
            || self == Close::SessionError(con::CON_CREDENTIAL_REVOKED.get())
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
    // nv-stx3's T6 rulings: key 12 names only features this card offered; the console's role is the one this card
    // bound (0x8021 key 16, T6c), and channel.dev is enabled only on a pdk binding
    let enabled = ack.enabled();
    if !enabled.unknown_in(SUPPORTED).is_empty()
        || ack.console_role != t.console_role
        || (enabled.contains(feature::CHANNEL_DEV) && t.console_role != ConsoleRole::Pdk)
    {
        return Err(err::ERR_MALFORMED_MESSAGE);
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

/// The card's HELLO (§3.10.1). Keys 12-13 are the node's mode and epoch (WP-D1-01 T6a); keys 15-16 the core's
/// facts (WP-D1-03 T6a); the others report what C1b knows: no capabilities digest yet, and no pending operations (key
/// 21 needs each operation's `idempotency_key`, which the core-upgrade record does not keep).
pub(crate) fn hello(t: &ChannelTarget) -> Hello {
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
        mode: t.mode,
        development_epoch: t.development_epoch,
        process: ProcessInstance {
            boot_id: process_instance(),
            start_counter: 1,
        },
        // keys 15-16 (WP-D1-03 T6a): what the packages store measured (zero while the loaded core is unknown)
        loaded_core: ArtifactDigest::from_cbe(t.loaded_core),
        core_generation: t.core_generation,
        journal_high_seq: t.journal_high_seq,
        capabilities_digest: [0; 32],
        inventory_revision: 0,
        // the owner ruling RE-1 on SEAM-23 (10 November 2026): no role runs under the agent and the card has no
        // role-assignment source, so key 20.4 is false (left off the wire) and key 20.3 lists no role. Key 20.2 is the
        // data stack's role units as sampled before this attempt (WP-D1-04 task 3)
        readiness: Readiness {
            management_ready: true,
            data_ready: t.data_ready,
            roles: Vec::new(),
            role_assignment: false,
        },
        pending_operations: Vec::new(),
        resume: None,
        limits_offer: ChannelLimits::DEFAULT,
        // §3.15.3: the revision of the last receipt this binding accepted (0x8021 key 19)
        desired_state_revision_seen: t.desired_state_revision_seen,
        critical_keys: Vec::new(),
    }
}

/// The channel task: sessions until aborted, with the R-C7 backoff between them. Before every attempt it re-reads the
/// binding through `renew` (a renewed credential is dialled at once); a binding it cannot re-read keeps the last one.
// the node facts each HELLO reads (mode, core, data stack) are one argument each, as the host holds them
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run(
    t: ChannelTarget,
    keys: Keys,
    timing: ChannelTiming,
    state: Arc<ChannelState>,
    renew: Arc<RenewStore>,
    devmode: Option<Arc<crate::devmode::DevMode>>,
    packages: Option<Arc<PackageHost>>,
    data_stack: Arc<super::data_stack::DataStack>,
) {
    let mut t = t;
    // RN-7: f is drawn once for this binding generation (the task's)
    let mut renewal = Renewal::new(renew, timing);
    let mut failures: u32 = 0;
    loop {
        // a released binding is never dialled again (SEAM-23 §3.7.3)
        if state.released().is_some() {
            state.set(false);
            state.closed(Close::Released);
            tracing::info!(
                binding_generation = t.g.get(),
                "nvcc/1 channel ended: the binding was released"
            );
            return;
        }
        if let Some(fresh) = renewal.store.current(t.binding_id) {
            t = fresh;
        }
        // T6a: every HELLO reports the mode and epoch as they are at this attempt, and (WP-D1-03 T6a) the core's facts
        t = with_mode(t, devmode.as_deref());
        t = with_core(t, packages.as_deref());
        // WP-D1-04 task 3: key 20.2 from the data stack's units now (systemctl children: off the runtime; a probe that
        // panics is not ready)
        t.data_ready = data_stack.sample_now().await;
        state.dials.fetch_add(1, Ordering::SeqCst);
        let close = attempt(
            &t,
            &keys,
            &state,
            &mut renewal,
            devmode.as_ref(),
            packages.as_ref(),
            Some(&data_stack),
        )
        .await;
        let was_up = state.is_connected();
        state.set(false);
        state.closed(close);
        // S5.16 task 5 (SEAM-23 §3.6.2): the console revoked the session's credential. The one handler journals the
        // binding revoked at the session's own generation; then the card stops reconnecting (no backoff loop) until a
        // local re-authorization (which starts a new channel task) or unregister. A notice for another generation, or a
        // batch that could not be written, takes the normal backoff: the next refusal acts
        if close.console_revoked() {
            match renewal
                .store
                .console_revoked(t.binding_id, t.credential_generation)
            {
                ConsoleRevoked::Revoked | ConsoleRevoked::NotActive => {
                    tracing::warn!(
                        binding_generation = t.g.get(),
                        credential_generation = t.credential_generation.get(),
                        cause = close.cause(),
                        "nvcc/1 channel ended: the console revoked the credential; not dialled again"
                    );
                    return;
                }
                ConsoleRevoked::OtherGeneration | ConsoleRevoked::Unavailable => {}
            }
        }
        if close == Close::Renewed {
            // RN-7 step 4: reconnect at once with the new credential
            tracing::info!(
                binding_generation = t.g.get(),
                "nvcc/1 channel closed to reconnect with the renewed credential"
            );
            failures = 0;
            continue;
        }
        if close == Close::DataStack {
            // M2: reconnect at once; the next HELLO samples the stack again
            tracing::info!(
                binding_generation = t.g.get(),
                data_ready = !t.data_ready,
                "nvcc/1 channel closed to report the changed data stack in a new HELLO"
            );
            failures = 0;
            continue;
        }
        // S2.4 (EX-D1-02): reconnect at once so the next HELLO reports the new mode and epoch and the console fences
        // the sessions pinned at the old one. The storm guard: the session ends ModeChanged only on a value that
        // differs from its HELLO, and the loop redials at once only when the node's state still differs from the HELLO
        // just sent ([`mode_reconnect_now`]), so each immediate reconnect carries a new (mode, epoch); one that does
        // not falls through to the R-C7 backoff below
        let sent = (t.mode, t.development_epoch);
        if close == Close::ModeChanged && mode_reconnect_now(sent, devmode.as_deref().map(mode_now))
        {
            tracing::info!(
                binding_generation = t.g.get(),
                mode = ?t.mode,
                development_epoch = t.development_epoch.get(),
                "nvcc/1 channel closed to report the changed development mode in a new HELLO"
            );
            failures = 0;
            continue;
        }
        // row 26r3 attempt 6 (MAJOR): reconnect at once so the next HELLO reports the core's new facts; the storm guard
        // as for the mode: only while the node's facts still differ from the HELLO just sent, else the backoff below
        if close == Close::CoreChanged
            && packages
                .as_deref()
                .is_some_and(|p| core_differs((t.loaded_core, t.core_generation), p.core_facts()))
        {
            tracing::info!(
                binding_generation = t.g.get(),
                core_generation = t.core_generation,
                "nvcc/1 channel closed to report the changed core in a new HELLO"
            );
            failures = 0;
            continue;
        }
        if close == Close::Released {
            tracing::info!(
                binding_generation = t.g.get(),
                "nvcc/1 channel closed after con.binding.released"
            );
            return;
        }
        match close {
            Close::Backpressure(b) => tracing::warn!(
                binding_generation = t.g.get(),
                cause = close.cause(),
                code = close.code(),
                f.frame_type = ?b.frame_type,
                f.frame_len = b.frame_len,
                f.capacity = b.capacity,
                f.queued = b.queued,
                f.waited_ms = b.waited_ms,
                "nvcc/1 channel closed"
            ),
            _ => tracing::warn!(
                binding_generation = t.g.get(),
                cause = close.cause(),
                code = close.code(),
                "nvcc/1 channel closed"
            ),
        }
        if was_up {
            failures = 0;
        }
        failures = failures.saturating_add(1);
        // a release during the backoff ends the task at the loop's top
        tokio::select! {
            () = tokio::time::sleep(backoff(timing, failures, jitter())) => {}
            () = state.release_wake.notified() => {}
        }
    }
}

/// One connection: TCP, TLS (R-C9), h2, the POST and the session.
async fn attempt(
    t: &ChannelTarget,
    keys: &Keys,
    state: &ChannelState,
    renewal: &mut Renewal,
    devmode: Option<&Arc<crate::devmode::DevMode>>,
    packages: Option<&Arc<PackageHost>>,
    data_stack: Option<&Arc<super::data_stack::DataStack>>,
) -> Close {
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
    let session = exchange(
        client, t, &origin, state, keys, renewal, devmode, packages, data_stack,
    );
    tokio::pin!(session);
    let close = tokio::select! {
        r = &mut conn => {
            state.conn_ended.fetch_add(1, Ordering::SeqCst);
            // S5.16 task 5: the frames the connection delivered before it ended (a SESSION_ERROR, a refusal and its
            // problem body) are still read, so the session's own close is not lost to the race; bounded
            let close = tokio::time::timeout(FLUSH, &mut session)
                .await
                .unwrap_or(Close::Ended);
            tracing::warn!(
                binding_generation = t.g.get(),
                error = ?r.err(),
                cause = close.cause(),
                code = close.code(),
                "nvcc/1 the h2 connection ended before the session returned its close"
            );
            return close;
        }
        c = &mut session => c,
    };
    // the session's handles are gone: let a last SESSION_ERROR leave, bounded
    let _ = tokio::time::timeout(FLUSH, &mut conn).await;
    close
}

/// The POST, then HELLO / HELLO_ACK and the session loop.
#[allow(
    clippy::too_many_arguments,
    reason = "the connection's parts, the renewal and the two hosts"
)]
async fn exchange(
    client: h2::client::SendRequest<Bytes>,
    t: &ChannelTarget,
    origin: &Origin,
    state: &ChannelState,
    keys: &Keys,
    renewal: &mut Renewal,
    devmode: Option<&Arc<crate::devmode::DevMode>>,
    packages: Option<&Arc<PackageHost>>,
    data_stack: Option<&Arc<super::data_stack::DataStack>>,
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
        // S5.16 task 5: a 409 names its cause in the problem's detail_code; only CON_CREDENTIAL_REVOKED is acted on
        if status == 409
            && problem_detail(resp.into_body(), handshake)
                .await
                .is_some_and(|d| con::CON_CREDENTIAL_REVOKED.name() == Some(d.as_str()))
        {
            return Close::RefusedRevoked;
        }
        return Close::Refused(status);
    }
    let mut s = Session {
        send,
        recv: resp.into_body(),
        buf: Vec::new(),
        unsent: 0,
        devmode: devmode.cloned(),
        packages: packages.cloned(),
        data_stack: data_stack.map(|d| (Arc::clone(d), d.subscribe())),
        mode_watch: devmode.map(|d| d.subscribe()),
        core_watch: packages.map(|p| p.subscribe_core_facts()),
    };
    s.run(t, state, handshake, keys, renewal).await
}

/// WP-D1-02 E1's agent-only e2e: [`exchange`] (the POST, HELLO / HELLO_ACK and the session) over an h2 connection the
/// test made, with production timing. TCP and the pinned TLS are [`attempt`]'s, tested on their own.
#[cfg(test)]
pub(crate) async fn exchange_over(
    client: h2::client::SendRequest<Bytes>,
    t: &ChannelTarget,
    keys: &Keys,
    renew: Arc<RenewStore>,
    packages: Option<Arc<PackageHost>>,
) -> Close {
    exchange_over_state(client, t, keys, renew, packages, &ChannelState::default()).await
}

/// [`exchange_over`] with the test's own `state`, so it can watch the session come up and ask for a release in it.
#[cfg(test)]
pub(crate) async fn exchange_over_state(
    client: h2::client::SendRequest<Bytes>,
    t: &ChannelTarget,
    keys: &Keys,
    renew: Arc<RenewStore>,
    packages: Option<Arc<PackageHost>>,
    state: &ChannelState,
) -> Close {
    // E1's e2e serves the upload routes only; no development-mode state (the card is in Production)
    exchange_over_dev(client, t, keys, renew, packages, state, None).await
}

/// [`exchange_over_state`] with the node's development-mode state `devmode` (S3.11: its failpoint registry, which the
/// channel's `con.channel.drop_mid_op` site reads); the session's target takes the mode and epoch `devmode` holds.
#[cfg(test)]
pub(crate) async fn exchange_over_dev(
    client: h2::client::SendRequest<Bytes>,
    t: &ChannelTarget,
    keys: &Keys,
    renew: Arc<RenewStore>,
    packages: Option<Arc<PackageHost>>,
    state: &ChannelState,
    devmode: Option<Arc<crate::devmode::DevMode>>,
) -> Close {
    let Some(origin) = Origin::of(&t.console_url) else {
        return Close::Config;
    };
    let t = with_mode(t.clone(), devmode.as_deref());
    let mut renewal = Renewal::new(renew, ChannelTiming::PRODUCTION);
    exchange(
        client,
        &t,
        &origin,
        state,
        keys,
        &mut renewal,
        devmode.as_ref(),
        packages.as_ref(),
        // no data stack to watch
        None,
    )
    .await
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

/// One frame's bytes on `stream_id` (0 for a session frame).
fn frame(frame_type: FrameType, flags: u16, stream_id: u64, body: &[u8]) -> Option<Bytes> {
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

/// The open channel: the request body the card writes, the response body it reads.
struct Session {
    send: SendStream<Bytes>,
    recv: RecvStream,
    /// Received bytes not yet a whole frame (kept across awaits: [`Session::next`] is cancel-safe).
    buf: Vec<u8>,
    /// Bytes handed to h2 beyond the stream's send capacity since the window was last open.
    unsent: usize,
    /// The node's development-mode state, read at every `dev.*` request (§3.12 check 8, T6c).
    devmode: Option<Arc<crate::devmode::DevMode>>,
    /// The packages store behind the channel-delegable upload routes (WP-D1-02 E1).
    packages: Option<Arc<PackageHost>>,
    /// WP-D1-04 task 3 (M2): the agent's data-stack state (held, so its sender lives) and a receiver of its changes.
    data_stack: Option<(
        Arc<super::data_stack::DataStack>,
        tokio::sync::watch::Receiver<Option<bool>>,
    )>,
    /// S2.4 (EX-D1-02): a receiver of the node's durable mode transitions (its sender lives in `devmode`).
    mode_watch: Option<tokio::sync::watch::Receiver<crate::devmode::ModeState>>,
    /// Row 26r3 attempt 6: a receiver of the core facts the packages store publishes after each upgrade reconciliation.
    core_watch: Option<tokio::sync::watch::Receiver<([u8; 32], Option<u64>)>>,
}

impl Session {
    /// Queues one session frame (stream 0), never more than [`OUTGOING_LIMIT`] past the send capacity.
    fn send_frame(&mut self, frame_type: FrameType, flags: u16, body: &[u8]) -> Result<(), Close> {
        self.send_frame_on(0, frame_type, flags, body)
    }

    /// Queues one frame on `stream_id`, never more than [`OUTGOING_LIMIT`] past the send capacity.
    fn send_frame_on(
        &mut self,
        stream_id: u64,
        frame_type: FrameType,
        flags: u16,
        body: &[u8],
    ) -> Result<(), Close> {
        let Some(f) = frame(frame_type, flags, stream_id, body) else {
            return Err(Close::Config);
        };
        let len = f.len();
        self.send.reserve_capacity(len);
        if self.send.capacity() >= len {
            self.unsent = 0;
        } else {
            self.unsent = self.unsent.saturating_add(len);
            if self.unsent > OUTGOING_LIMIT {
                let backlog = Backlog {
                    frame_type,
                    frame_len: len,
                    capacity: self.send.capacity(),
                    queued: self.unsent,
                    waited_ms: 0,
                };
                self.send.send_reset(h2::Reason::CANCEL);
                return Err(Close::Backpressure(backlog));
            }
        }
        // the session is one h2 stream: only GOAWAY and SESSION_ERROR end it; a per-stream RESPONSE's
        // FLAG_END_STREAM ends its nvcc stream only
        let end = flags & FLAG_END_STREAM != 0
            && matches!(frame_type, FrameType::GoAway | FrameType::SessionError);
        self.send.send_data(f, end).map_err(|_| Close::Ended)
    }

    /// The RESPONSE to the console's REQUEST on `stream_id`, never queued past the stream's send capacity: it waits for
    /// the console's window (h2 `poll_capacity`) and goes to h2 in pieces as window is granted, because one frame (up
    /// to the max frame body) can be larger than the whole window, which h2 never grants past. The console's reader
    /// reassembles frames from the byte stream. No window for `bound` closes `backpressure`. `Ok(true)` when it waited.
    async fn respond(
        &mut self,
        stream_id: u64,
        out: &[u8],
        bound: Duration,
    ) -> Result<bool, Close> {
        let Some(mut rest) = frame(FrameType::Response, FLAG_END_STREAM, stream_id, out) else {
            return Err(Close::Config);
        };
        let frame_len = rest.len();
        let start = Instant::now();
        let mut waited = false;
        while !rest.is_empty() {
            self.send.reserve_capacity(rest.len());
            let granted = self.send.capacity();
            if granted == 0 {
                waited = true;
                let more = tokio::time::timeout_at(
                    start + bound,
                    std::future::poll_fn(|cx| self.send.poll_capacity(cx)),
                )
                .await;
                match more {
                    Ok(Some(Ok(_))) => continue,
                    Ok(None | Some(Err(_))) => return Err(Close::Ended),
                    Err(_) => {
                        let backlog = Backlog {
                            frame_type: FrameType::Response,
                            frame_len,
                            capacity: self.send.capacity(),
                            queued: rest.len(),
                            waited_ms: u64::try_from(start.elapsed().as_millis())
                                .unwrap_or(u64::MAX),
                        };
                        self.send.send_reset(h2::Reason::CANCEL);
                        return Err(Close::Backpressure(backlog));
                    }
                }
            }
            let piece = rest.split_to(granted.min(rest.len()));
            // a RESPONSE's FLAG_END_STREAM ends its nvcc stream only, never the session's h2 stream
            self.send
                .send_data(piece, false)
                .map_err(|_| Close::Ended)?;
        }
        // capacity was granted after everything queued before: nothing is past the window now
        self.unsent = 0;
        Ok(waited)
    }

    /// Sends `GOAWAY(reason)` and ends the request body (or resets the stream when the body cannot be encoded).
    fn goaway(&mut self, reason: u32) {
        let goaway = GoAway {
            last_accepted_stream: 0,
            reason,
            retry_after_ms: 0,
        }
        .encode();
        match goaway {
            Ok(b) => {
                let _ = self.send_frame(FrameType::GoAway, FLAG_END_STREAM, &b);
            }
            Err(_) => self.send.send_reset(h2::Reason::NO_ERROR),
        }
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
    async fn run(
        &mut self,
        t: &ChannelTarget,
        state: &ChannelState,
        handshake: Duration,
        keys: &Keys,
        renewal: &mut Renewal,
    ) -> Close {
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
        self.heartbeat(hb, &ack, t, state, keys, renewal).await
    }

    /// The session after HELLO_ACK: PING every `hb` ms, PONG every PING, dead after 3 × `hb` of silence; the RN-7
    /// renewal when it is due.
    async fn heartbeat(
        &mut self,
        hb: u64,
        ack: &HelloAck,
        t: &ChannelTarget,
        state: &ChannelState,
        keys: &Keys,
        renewal: &mut Renewal,
    ) -> Close {
        // C3 (R-C3-9): the session's target follows an applied delegation update, so a renewal REQUEST carries the
        // new key 13; the §3.12 view of console requests
        let mut tt = t.clone();
        let mut auth = SessionAuth::new(t, ack.enabled().contains(feature::CHANNEL_DEV))
            .with_receipts(
                ack.enabled()
                    .contains(feature::CHANNEL_DESIRED_STATE_RECEIPT),
            );
        let max_body = ack.limits.max_frame_body;
        let period = Duration::from_millis(hb);
        let silence = Duration::from_millis(hb.saturating_mul(SILENCE_HEARTBEATS));
        let mut ping = tokio::time::interval_at(Instant::now() + period, period);
        let mut ping_seq: u64 = 0;
        let mut last_seen = Instant::now();
        // RN-2: the card's streams are even, from 2; its requests count from 1
        let mut next_stream: u64 = 2;
        let mut seq = NonZeroU64::MIN;
        let mut inflight: Option<InFlight> = None;
        let mut failed_here = false;
        let mut wake = renewal.wake(&tt, failed_here);
        // M2: the data stack as sampled since this session's HELLO; a sample that differs from it ends the session
        let mut data = self.data_stack.take();
        if let Some((_, rx)) = data.as_mut()
            && rx
                .borrow_and_update()
                .is_some_and(|now| now != tt.data_ready)
        {
            self.goaway(con::CON_SESSION_SUPERSEDED.get());
            return Close::DataStack;
        }
        // S2.4 (EX-D1-02): the node's mode and epoch as its durable transitions left them since this session's HELLO
        // (keys 12-13); a transition that landed between the HELLO's read and this point ends the session at once
        let sent = (tt.mode, tt.development_epoch);
        let mut mode = self.mode_watch.take();
        if let Some(rx) = mode.as_mut()
            && hello_mode(*rx.borrow_and_update()) != sent
        {
            self.goaway(con::CON_SESSION_SUPERSEDED.get());
            return Close::ModeChanged;
        }
        // row 26r3 attempt 6 (MAJOR): the core facts since this session's HELLO (keys 15-16); an upgrade that completed
        // between the HELLO's read and this point ends the session at once, as one completing later does (below)
        let sent_core = (tt.loaded_core, tt.core_generation);
        let mut core = self.core_watch.take();
        if let Some(rx) = core.as_mut()
            && core_differs(sent_core, *rx.borrow_and_update())
        {
            self.goaway(con::CON_SESSION_SUPERSEDED.get());
            return Close::CoreChanged;
        }
        loop {
            tokio::select! {
                // the release arm is polled first: a frame that is ready in the same wakeup never wins over it
                biased;
                // the binding left `active` durably (SEAM-23 §3.7.3, §3.13): the notice goes before the close, and no
                // answer is awaited (the binding is no longer the card's to act under)
                () = state.release_wake.notified() => {
                    let Some(reason) = state.released() else {
                        continue;
                    };
                    match released_request(&tt, seq, reason) {
                        Some(body) => {
                            if let Err(c) = self.send_frame_on(next_stream, FrameType::Request, 0, &body) {
                                tracing::warn!(
                                    binding_generation = tt.g.get(),
                                    cause = c.cause(),
                                    "nvcc/1 con.binding.released was not queued; the channel closes without it"
                                );
                            }
                        }
                        None => tracing::warn!(
                            binding_generation = tt.g.get(),
                            "nvcc/1 con.binding.released was not built; the channel closes without it"
                        ),
                    }
                    self.goaway(con::CON_BINDING_STALE.get());
                    // the GOAWAY ended the card's side; the session's handles must outlive the write: a dropped h2
                    // stream is reset and its unwritten frames discarded, so the notice would never leave (the
                    // console double received 0 bytes then RST_STREAM(CANCEL) without this). Wait, bounded, for the
                    // console to end its side; whatever it sends meanwhile is not acted on
                    let drain = async {
                        while let Ok(Some(_)) = self.next(max_body).await {}
                    };
                    if tokio::time::timeout(RELEASE_DRAIN, drain).await.is_err() {
                        tracing::warn!(
                            binding_generation = tt.g.get(),
                            "nvcc/1 con.binding.released: the console did not end its side in time"
                        );
                    }
                    return Close::Released;
                }
                // RN-7: a renewal is due, or the one in flight had no RESPONSE within RENEW_TTL_MS
                () = tokio::time::sleep_until(wake) => {
                    if inflight.take().is_some() {
                        // C2d ruling: a renewal timeout closes the session; retry_at_s is set, so the next session
                        // renews at once (the RN-5 retry)
                        renewal.failed(&tt, "timeout", 0);
                        self.goaway(err::ERR_DEADLINE_EXCEEDED.get());
                        return Close::RenewTimeout;
                    } else if !renewal.renew_now(&tt, renewal.now_s(), failed_here) {
                        // the capped wait ended before the renewal point: re-armed below (C2c review HIGH-1)
                    } else if let Some((request_id, body)) = renew_request(&tt, ack, seq, keys) {
                        if let Err(c) = self.send_frame_on(next_stream, FrameType::Request, 0, &body) {
                            return c;
                        }
                        inflight = Some(InFlight {
                            stream: next_stream,
                            request_id,
                            deadline: Instant::now() + Duration::from_millis(RENEW_TTL_MS),
                        });
                        next_stream = next_stream.saturating_add(2);
                        seq = seq.saturating_add(1);
                    } else {
                        renewal.failed(&tt, "request_not_built", 0);
                        failed_here = true;
                    }
                    wake = match &inflight {
                        Some(f) => f.deadline,
                        None => renewal.wake(&tt, failed_here),
                    };
                }
                _ = ping.tick() => {
                    let seq = ping_seq.to_be_bytes();
                    ping_seq = ping_seq.wrapping_add(1);
                    if let Err(c) = self.send_frame(FrameType::Ping, 0, &seq) {
                        return c;
                    }
                }
                // M2 (WP-D1-04 task 3): the stack stopped or started; close and reconnect at once with a new HELLO
                changed = async {
                    match data.as_mut() {
                        Some((_, rx)) => rx.changed().await.map(|()| *rx.borrow_and_update()),
                        None => std::future::pending().await,
                    }
                } => match changed {
                    Ok(Some(now)) if now != tt.data_ready => {
                        self.goaway(con::CON_SESSION_SUPERSEDED.get());
                        return Close::DataStack;
                    }
                    Ok(_) => {}
                    // the sender lives as long as `data` holds the state: never; stop watching rather than spin
                    Err(_) => data = None,
                },
                // S2.4 (EX-D1-02): a local development enable or disable is durable; close and reconnect at once with a
                // new HELLO, so the console fences the sessions pinned at the old epoch (SEAM-23 §3.20.1)
                changed = async {
                    match mode.as_mut() {
                        Some(rx) => rx.changed().await.map(|()| hello_mode(*rx.borrow_and_update())),
                        None => std::future::pending().await,
                    }
                } => match changed {
                    Ok(now) if now != sent => {
                        tracing::info!(
                            binding_generation = tt.g.get(),
                            mode = ?now.0,
                            development_epoch = now.1.get(),
                            "nvcc/1 development mode changed since the HELLO; the session closes"
                        );
                        self.goaway(con::CON_SESSION_SUPERSEDED.get());
                        return Close::ModeChanged;
                    }
                    Ok(_) => {}
                    // the sender lives in the session's `devmode`: never; stop watching rather than spin
                    Err(_) => mode = None,
                },
                // row 26r3 attempt 6 (MAJOR): a core upgrade completed in this session (at the console's GET of its view
                // or by the readiness driver) and moved key 16; close and reconnect at once with a new HELLO, so the
                // console's next plan carries the node's core_generation (SEAM-17 §3.15 revision_conflict)
                changed = async {
                    match core.as_mut() {
                        Some(rx) => rx.changed().await.map(|()| *rx.borrow_and_update()),
                        None => std::future::pending().await,
                    }
                } => match changed {
                    Ok(now) if core_differs(sent_core, now) => {
                        tracing::info!(
                            binding_generation = tt.g.get(),
                            core_generation_sent = sent_core.1,
                            core_generation = ?now.1,
                            "nvcc/1 the core's facts changed since the HELLO; the session closes"
                        );
                        self.goaway(con::CON_SESSION_SUPERSEDED.get());
                        return Close::CoreChanged;
                    }
                    Ok(_) => {}
                    // the sender lives in the session's `packages`: never; stop watching rather than spin
                    Err(_) => core = None,
                },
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
                            // RN-2: the RESPONSE to the renewal in flight, on its stream
                            FrameType::Response
                                if inflight.as_ref().is_some_and(|f| f.stream == header.stream_id) =>
                            {
                                let Some(f) = inflight.take() else {
                                    return self.error(err::ERR_INTERNAL);
                                };
                                match renew_outcome(&body, f.request_id, &tt, &renewal.store) {
                                    Ok(_) => {
                                        renewal.installed();
                                        // RN-7 step 4: the new credential is durable; close and reconnect with it
                                        self.goaway(con::CON_SESSION_SUPERSEDED.get());
                                        return Close::Renewed;
                                    }
                                    Err((cause, code)) => {
                                        renewal.failed(&tt, cause, code);
                                        failed_here = true;
                                        wake = renewal.wake(&tt, failed_here);
                                    }
                                }
                            }
                            // a late RESPONSE to a renewal this session already gave up on (an even stream it opened)
                            FrameType::Response
                                if header.stream_id % 2 == 0 && header.stream_id < next_stream => {}
                            // C3: a console REQUEST on its odd stream (the reader checked the parity)
                            FrameType::Request => {
                                let received = Instant::now();
                                if let Err(code) = auth.stream(header.stream_id) {
                                    return self.error(code);
                                }
                                let req = match ChannelRequest::decode(&body) {
                                    Ok(r) => r,
                                    Err(BodyError::UnknownCriticalKey(_)) => {
                                        return self.error(err::ERR_UNKNOWN_REQUIRED_CAPABILITY);
                                    }
                                    Err(_) => return self.error(err::ERR_MALFORMED_MESSAGE),
                                };
                                if let Err(code) = auth.seq(&req) {
                                    return self.error(code);
                                }
                                // check 8 reads the node's mode and epoch as they are now, never the HELLO's; a card
                                // without development-mode state is in Production
                                let (mode, epoch) = self
                                    .devmode
                                    .as_deref()
                                    .map_or((ModeCode::Production, NonZeroU64::MIN), mode_now);
                                // SEAM-23 INV-CON-16: a binding that left `active` durably acts on nothing more, even a
                                // request read in the same wakeup as the release (the release arm runs first, biased)
                                let authorized = if state.released().is_some() {
                                    Err(con::CON_BINDING_STALE)
                                } else {
                                    auth.authorize(&req, received, Instant::now(), (mode, epoch.get()))
                                };
                                let resp = match authorized {
                                    Ok(ConsoleOp::DelegationUpdate(u)) => match update_delegation(
                                        &renewal.store,
                                        tt.binding_id,
                                        auth.delegation_revision,
                                        &u,
                                    ) {
                                        Ok(a) => {
                                            // R-C3-9: durable now; the next request is checked against it
                                            auth.delegated(&a);
                                            tt.delegation_revision = a.delegation_revision.get();
                                            tt.delegated_actions.clone_from(&a.effective);
                                            answered(req.request_id, &a)
                                                .unwrap_or_else(|| refusal(req.request_id, err::ERR_INTERNAL))
                                        }
                                        Err(code) => refusal(req.request_id, code),
                                    },
                                    // S2.11 slices 2 and 3: the dump and profile ops wait on the helper, off this task
                                    Ok(ConsoleOp::Dev(op))
                                        if matches!(
                                            op.handler,
                                            dev::Handler::DumpsCapture
                                                | dev::Handler::DumpsList
                                                | dev::Handler::DumpsFetch
                                                | dev::Handler::ProfilesStart
                                        ) =>
                                    {
                                        dev::dumps(op, &req, tt.binding_id, self.packages.as_ref()).await
                                    }
                                    // S2.13 PR-4: the bundle contribution takes the store's locks, off this task
                                    Ok(ConsoleOp::Dev(op)) if op.handler == dev::Handler::BundleCapture => {
                                        dev::bundle(&req, self.packages.as_ref()).await
                                    }
                                    // test-clock slice (c) of SEAM-06: storage's script operation, off this task
                                    Ok(ConsoleOp::Dev(op))
                                        if matches!(op.handler, dev::Handler::TestClockSet | dev::Handler::TestClockGet) =>
                                    {
                                        dev::test_clock(op, &req, self.devmode.clone()).await
                                    }
                                    Ok(ConsoleOp::Dev(op)) => {
                                        // T6d: the binding as the journal holds it now (this session's view if the
                                        // binding is no longer active), the mode and epoch check 8 just read
                                        let now = renewal.store.current(tt.binding_id);
                                        let ctx = dev::DevContext {
                                            target: now.as_ref().unwrap_or(&tt),
                                            mode,
                                            development_epoch: epoch,
                                            devmode: self.devmode.as_deref(),
                                            // S2.11: the provider set the packages store drives, when it has one
                                            providers: self
                                                .packages
                                                .as_deref()
                                                .and_then(PackageHost::providers)
                                                .map(Arc::as_ref),
                                        };
                                        dev::answer(op, &req, received, Instant::now(), &ctx)
                                    }
                                    // T5 (§3.15.3): verified and journalled, executes nothing; an ordinary RESPONSE
                                    Ok(ConsoleOp::DesiredStatePut(put)) => {
                                        match accept_receipt(&renewal.store, tt.binding_id, &put) {
                                            Ok(_) => receipt_accepted(req.request_id),
                                            Err(code) => refusal(req.request_id, code),
                                        }
                                    }
                                    Ok(ConsoleOp::Unimplemented) => refusal(req.request_id, err::ERR_UNSUPPORTED),
                                    // WP-D1-02 E1: §3.12 step 10, the node route as the binding's console delegate
                                    Ok(ConsoleOp::Http(call)) => {
                                        #[cfg(feature = "dev-failpoints")]
                                        let mid_op = super::console::faults::install_or_update(call.method, call.group);
                                        let resp = dispatch::http(
                                            call,
                                            req.request_id,
                                            tt.binding_id,
                                            self.packages.as_ref(),
                                        )
                                        .await;
                                        // S3.11 con.channel.drop_mid_op: the route did its work, its answer never
                                        // leaves; the stream is reset as a lost connection is
                                        #[cfg(feature = "dev-failpoints")]
                                        if mid_op
                                            && super::console::faults::channel_point(
                                                self.devmode.as_deref().map(crate::devmode::DevMode::faults),
                                            )
                                        {
                                            self.send.send_reset(h2::Reason::CANCEL);
                                            return Close::FaultDropped;
                                        }
                                        resp
                                    }
                                    Err(code) => refusal(req.request_id, code),
                                };
                                if let Some(e) = &resp.error {
                                    tracing::warn!(
                                        binding_generation = tt.g.get(),
                                        code = e.code,
                                        "nvcc/1 console request refused"
                                    );
                                }
                                let Ok(out) = resp.encode() else {
                                    return self.error(err::ERR_INTERNAL);
                                };
                                // bounded as a silent console is: a console that grants no window for 3 x heartbeat
                                // is as dead
                                match self.respond(header.stream_id, &out, silence).await {
                                    // the console returned window, so it is reading: not silent, though the frames it
                                    // sent meanwhile are still unread
                                    Ok(true) => last_seen = Instant::now(),
                                    Ok(false) => {}
                                    Err(c) => return c,
                                }
                            }
                            // R-C3: the card serves no console DATA, EVENT, CANCEL or WINDOW_UPDATE yet, and a RESPONSE on
                            // a stream the card never opened is refused with them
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

/// The renewal REQUEST a session waits on.
struct InFlight {
    stream: u64,
    request_id: RequestId,
    /// `RENEW_TTL_MS` after the REQUEST was queued.
    deadline: Instant,
}

/// The bound on a refused channel open's problem body the card reads.
const MAX_PROBLEM_BODY: usize = 8 * 1024;

/// The `detail_code` of a refused channel open's problem document, read within `within` and [`MAX_PROBLEM_BODY`];
/// `None` for no body, a body past either bound, or no `detail_code`.
async fn problem_detail(mut body: RecvStream, within: Duration) -> Option<String> {
    let read = async {
        let mut buf = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.ok()?;
            let _ = body.flow_control().release_capacity(chunk.len());
            buf.extend_from_slice(&chunk);
            if buf.len() > MAX_PROBLEM_BODY {
                return None;
            }
        }
        Some(buf)
    };
    let buf = tokio::time::timeout(within, read).await.ok()??;
    problem_detail_of(&buf)
}

/// The `detail_code` member of a problem document `body`, if it has one.
pub(crate) fn problem_detail_of(body: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct P {
        detail_code: Option<String>,
    }
    serde_json::from_slice::<P>(body).ok()?.detail_code
}

fn session_error_code(body: &[u8]) -> u32 {
    SessionError::decode(body).map_or(0, |e| e.status.code)
}

fn goaway_reason(body: &[u8]) -> u32 {
    GoAway::decode(body).map_or(0, |g| g.reason)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)] // test module
    use nv_stx_console_proto::binding::ConsoleRole;
    use nv_stx_console_proto::hello::CredentialStatus;
    use nv_stx_types::id::ChannelSessionId;

    use super::*;

    /// The test leaf's own lifetime: 3 days, not the profile's 7, so the schedule must come from the leaf.
    const LIFE: u64 = 3 * 86_400;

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
            credential_not_before: 1_800_000_000 - LIFE,
            credential_not_after: 1_800_000_000,
            delegation_revision: 1,
            delegated_actions: vec![ActionGroup::Observe],
            revoked_credential_floor: None,
            desired_state_revision_seen: None,
            key_epoch: 3,
            chain: Vec::new(),
            journal_high_seq: 9,
            console_role: ConsoleRole::Pdk,
            mode: ModeCode::Production,
            development_epoch: NonZeroU64::MIN,
            loaded_core: [0; 32],
            core_generation: 0,
            data_ready: false,
        }
    }

    /// RN-7's schedule: notBefore + lifetime × f with f in [0.4, 0.6]; the retry point is 10 % of the remaining
    /// lifetime; a failure makes the next session renew at once, the same session wait for the retry point; the test
    /// override renews at once only below its generation.
    #[test]
    fn renewal_is_due_at_the_drawn_fraction_and_retries_per_rn7() {
        let t = target();
        let (nb, na) = (t.credential_not_before, t.credential_not_after);
        assert_eq!(scheduled_renewal_s(nb, na, 500), nb + LIFE / 2);
        assert_eq!(scheduled_renewal_s(nb, na, 400), nb + LIFE * 4 / 10);
        assert_eq!(scheduled_renewal_s(nb, na, 600), nb + LIFE * 6 / 10);
        assert_eq!(retry_after_failure_s(1_000, 900), 910);
        assert_eq!(retry_after_failure_s(1_000, 2_000), 2_000);

        let d = std::env::temp_dir().join(format!("nvstx-renew-due-{}", std::process::id()));
        // a fresh journal: an earlier process of the same pid left this directory and its `<dir>.audit` sibling
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(crate::journal::store::audit_dir_of(&d));
        let _ = std::fs::create_dir_all(&d);
        let store = crate::journal::store::Store::open_settled(&d, [0x42; 16]).unwrap();
        let j: Arc<Mutex<dyn crate::bootstrap_store::Journal>> = Arc::new(Mutex::new(store));
        let keys: Keys =
            Arc::new(nv_stx_identity::keystore::FileKeyStore::create(d.join("k")).unwrap());
        let rs = Arc::new(RenewStore::new(j, keys, std::time::Instant::now(), 0));
        for timing in [
            ChannelTiming::PRODUCTION,
            ChannelTiming {
                renew_below: NonZeroU64::new(2),
                ..ChannelTiming::PRODUCTION
            },
        ] {
            let mut r = Renewal::new(Arc::clone(&rs), timing);
            assert!((FRACTION_PM.0..=FRACTION_PM.1).contains(&r.fraction_pm));
            let sched = scheduled_renewal_s(nb, na, r.fraction_pm);
            let now = nb + 10;
            let forced = timing.renew_below.is_some();
            assert_eq!(r.due_s(&t, now, false), if forced { now } else { sched });
            // the override stops at its generation
            let mut t2 = t.clone();
            t2.credential_generation = NonZeroU64::new(2).unwrap();
            assert_eq!(r.due_s(&t2, now, false), sched);
            // after a failure: this session waits for the retry point, the next one renews at once
            r.retry_at_s = Some(retry_after_failure_s(t.credential_not_after, now));
            assert_eq!(
                r.due_s(&t, now, true),
                now + (t.credential_not_after - now) / 10
            );
            assert_eq!(r.due_s(&t2, now, false), now);
        }
        // C2c review HIGH-2: a renewal point already in the past (a card clock ahead, a short leaf) renews once, and
        // after that install not again before the minimum interval
        let mut r = Renewal::new(Arc::clone(&rs), ChannelTiming::PRODUCTION);
        let mut late = t.clone();
        late.credential_not_before = 1_000;
        late.credential_not_after = 1_000 + LIFE;
        let now = 10 * LIFE;
        assert!(r.renew_now(&late, now, false));
        r.installed_at_s = Some(now);
        let floor = now + LIFE * MIN_RENEW_INTERVAL_PM / 1000;
        assert_eq!(r.due_s(&late, now, false), floor);
        assert!(!r.renew_now(&late, now + 1, false));
        assert!(r.renew_now(&late, floor, false));
        // a failure after the install does not bring the next attempt before the floor either
        r.retry_at_s = Some(now + 1);
        assert!(!r.renew_now(&late, now + 1, true));
        assert!(!r.renew_now(&late, now + 1, false));
        // C2c review HIGH-1: a renewal point beyond the 24 h wait cap is not due when the capped wait ends
        let r = Renewal::new(Arc::clone(&rs), ChannelTiming::PRODUCTION);
        assert!(!r.renew_now(&t, nb + MAX_RENEW_WAIT_S, false));
        assert!(r.renew_now(&t, scheduled_renewal_s(nb, na, r.fraction_pm), false));
        // the profile's lifetime is not used: a 7-day schedule point would be later than the 3-day leaf's
        assert!(r.renew_now(&t, nb + LIFE * 6 / 10, false));

        // #1187 MED-2: for a short leaf (here 1 000 s, so 0.4 × lifetime = 400 s) the floor after an install is the
        // absolute 3 600 s, never 0.4 × lifetime
        assert_eq!(install_floor_s(1_000, 2_000), MIN_RENEW_FLOOR_S);
        assert_eq!(install_floor_s(nb, na), LIFE * MIN_RENEW_INTERVAL_PM / 1000);
        let mut r = Renewal::new(Arc::clone(&rs), ChannelTiming::PRODUCTION);
        let mut short = t.clone();
        short.credential_not_before = 1_000;
        short.credential_not_after = 2_000;
        let now = 1_500;
        r.installed_at_s = Some(now);
        assert!(r.due_s(&short, now, false) >= now + 3_600);
        assert!(!r.renew_now(&short, now + 3_599, false));
        assert!(r.renew_now(&short, now + 3_600, false));

        // C2d ruling, the timeout decision: the failure the timeout branch records makes the next session renew at
        // once (the RN-5 retry), and the close it returns names `renew_timeout`
        let mut r = Renewal::new(Arc::clone(&rs), ChannelTiming::PRODUCTION);
        assert_eq!(
            r.due_s(&t, nb + 10, false),
            scheduled_renewal_s(nb, na, r.fraction_pm)
        );
        r.failed(&t, "timeout", 0);
        let now = r.now_s();
        assert_eq!(r.due_s(&t, now, false), now);
        assert_eq!(
            (Close::RenewTimeout.cause(), Close::RenewTimeout.code()),
            ("renew_timeout", 0)
        );
        let _ = std::fs::remove_dir_all(&d);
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
            features_enabled: None,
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
        a.features_required = FeatureSet::EMPTY.with(9);
        assert_eq!(check_ack(&a, &t), Err(err::ERR_UNKNOWN_REQUIRED_CAPABILITY));
    }

    /// WP-D1-01 T6a, HELLO_ACK key 12 (nv-stx3's ruling): ALLOW channel.dev enabled by a PDK console, and an absent key
    /// (an older console: only the required features); DENY channel.dev enabled by a production console, and a bit
    /// the card never offered, each a SESSION_ERROR.
    #[test]
    fn hello_ack_enables_channel_dev_only_from_a_pdk_console_and_only_what_the_card_offered() {
        let t = target();
        let dev = FeatureSet::EMPTY
            .with(feature::CHANNEL_CORE)
            .with(feature::CHANNEL_DEV);
        let mut a = ack(&t);
        a.features_enabled = Some(dev);
        assert_eq!(check_ack(&a, &t), Ok(()));
        assert!(a.enabled().contains(feature::CHANNEL_DEV));
        let a = ack(&t);
        assert_eq!(a.features_enabled, None);
        assert!(!a.enabled().contains(feature::CHANNEL_DEV));
        assert_eq!(check_ack(&a, &t), Ok(()));

        let mut a = ack(&t);
        a.features_enabled = Some(dev);
        a.console_role = ConsoleRole::Production;
        assert_eq!(check_ack(&a, &t), Err(err::ERR_MALFORMED_MESSAGE));
        let mut a = ack(&t);
        a.features_enabled = Some(FeatureSet::EMPTY.with(feature::CHANNEL_CORE).with(9));
        assert_eq!(check_ack(&a, &t), Err(err::ERR_MALFORMED_MESSAGE));
        let mut a = ack(&t);
        a.features_enabled = Some(FeatureSet::EMPTY.with(feature::CHANNEL_DATA));
        assert_eq!(check_ack(&a, &t), Err(err::ERR_MALFORMED_MESSAGE));
    }

    /// WP-D1-01 T6c (the XO's T6a MED; nv-stx3's ruling): the console's role is the one the card bound (`0x8021` key
    /// 16), never the HELLO_ACK's. DENY: a binding recorded `production` whose console claims `pdk` (with or without
    /// channel.dev), and a `production` ack enabling channel.dev on it; a `pdk` binding whose console claims
    /// `production`. ALLOW: a `pdk` binding with a `pdk` ack enabling channel.dev; a `production` binding with a
    /// `production` ack and channel.core only.
    #[test]
    fn hello_ack_role_must_be_the_bound_role_and_channel_dev_needs_a_pdk_binding() {
        let core = FeatureSet::EMPTY.with(feature::CHANNEL_CORE);
        let dev = core.with(feature::CHANNEL_DEV);
        let with = |role: ConsoleRole| {
            let mut t = target();
            t.console_role = role;
            t
        };
        let acked = |t: &ChannelTarget, role: ConsoleRole, f: FeatureSet| {
            let mut a = ack(t);
            a.console_role = role;
            a.features_enabled = Some(f);
            a
        };
        let prod = with(ConsoleRole::Production);
        let pdk = with(ConsoleRole::Pdk);
        for (t, role, f) in [
            (&prod, ConsoleRole::Pdk, dev),
            (&prod, ConsoleRole::Pdk, core),
            (&prod, ConsoleRole::Production, dev),
            (&pdk, ConsoleRole::Production, core),
        ] {
            assert_eq!(
                check_ack(&acked(t, role, f), t),
                Err(err::ERR_MALFORMED_MESSAGE),
                "bound {:?}, ack {role:?}",
                t.console_role
            );
        }
        assert_eq!(check_ack(&acked(&pdk, ConsoleRole::Pdk, dev), &pdk), Ok(()));
        assert_eq!(
            check_ack(&acked(&prod, ConsoleRole::Production, core), &prod),
            Ok(())
        );
    }

    /// The HELLO offers `channel.core` and `channel.dev`, requires nothing, and carries the binding's identity and
    /// generations and the node's mode and epoch (T6a: never a constant); it encodes and decodes to itself.
    #[test]
    fn hello_offers_channel_core_and_carries_the_binding() {
        let mut t = target();
        // WP-D1-03 T6a: keys 15-16 are the target's core facts (with_core fills them before every attempt)
        t.loaded_core = [5; 32];
        t.core_generation = 2;
        let h = hello(&t);
        assert_eq!(
            (h.loaded_core, h.core_generation),
            (ArtifactDigest::from_cbe([5; 32]), 2)
        );
        assert_eq!(h.features_supported, SUPPORTED);
        assert!(SUPPORTED.contains(feature::CHANNEL_DEV));
        assert_eq!(
            (h.mode, h.development_epoch),
            (ModeCode::Production, NonZeroU64::MIN)
        );
        t.mode = mode_code(nv_stx_config::devmode::NodeMode::Development);
        t.development_epoch = NonZeroU64::new(3).unwrap();
        let h = hello(&t);
        assert_eq!(
            (h.mode, h.development_epoch),
            (ModeCode::Development, NonZeroU64::new(3).unwrap())
        );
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

    /// RE-1: the card has no role-assignment source, so its HELLO says so (key 20.4 false) and lists no role; the
    /// console decodes the same.
    #[test]
    fn hello_reports_no_role_assignment_source_and_no_roles() {
        let h = hello(&target());
        assert!(!h.readiness.role_assignment);
        assert!(h.readiness.roles.is_empty());
        let back = Hello::decode(&h.encode().unwrap()).unwrap();
        assert!(!back.readiness.role_assignment);
        assert!(back.readiness.roles.is_empty());
    }

    /// WP-D1-04 task 3: key 20.2 is the target's sampled data-stack state, both ways, and survives the codec.
    #[test]
    fn hello_carries_the_sampled_data_stack_state() {
        for up in [true, false] {
            let t = ChannelTarget {
                data_ready: up,
                ..target()
            };
            let h = hello(&t);
            assert_eq!(h.readiness.data_ready, up);
            assert!(h.readiness.management_ready);
            let back = Hello::decode(&h.encode().unwrap()).unwrap();
            assert_eq!(back.readiness.data_ready, up);
        }
    }

    /// T6a: before every attempt the HELLO's mode and epoch are read from the node's development-mode state, so an
    /// enable (Production at 1 to Development at 2) is what the next HELLO reports.
    #[test]
    fn every_attempt_reports_the_node_mode_and_epoch_it_reads_then() {
        use crate::devmode::tests::{ROOT, dev_card, request};
        let d = std::env::temp_dir().join(format!("nvstx-channel-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let c = dev_card(&d, true);
        let t = with_mode(target(), Some(&c.dev));
        assert_eq!(
            (t.mode, t.development_epoch.get()),
            (ModeCode::Production, 1)
        );
        c.dev.enable(ROOT, &request(Some("nvme1n1p1"))).unwrap();
        let t = with_mode(t, Some(&c.dev));
        let h = hello(&t);
        assert_eq!(
            (h.mode, h.development_epoch.get()),
            (ModeCode::Development, 2)
        );
        // without a development-mode state the target is unchanged
        assert_eq!(with_mode(t.clone(), None).mode, ModeCode::Development);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// S5.16 task 5 (SEAM-23 §3.6.2): which closes run `con.binding.console_revoked`. DENY (the redials end): the
    /// console's `SESSION_ERROR(CON_CREDENTIAL_REVOKED)` and a channel open refused `409` whose problem names
    /// `CON_CREDENTIAL_REVOKED`. ALLOW (the binding and the R-C7 backoff are kept): `SESSION_ERROR(CON_BINDING_STALE)`,
    /// a `GOAWAY` carrying the revoked code, a plain `409` (another detail, none, or a body that is no problem), a
    /// transport loss and a silent console.
    #[test]
    fn only_a_console_credential_revocation_ends_the_redials() {
        let revoked = con::CON_CREDENTIAL_REVOKED.get();
        assert!(Close::SessionError(revoked).console_revoked());
        assert!(Close::RefusedRevoked.console_revoked());
        assert_eq!(Close::RefusedRevoked.code(), revoked);
        for keep in [
            Close::SessionError(con::CON_BINDING_STALE.get()),
            Close::SessionError(0),
            Close::GoAway(revoked),
            Close::Refused(409),
            Close::Connect,
            Close::Ended,
            Close::Silent,
            Close::Tls(err::ERR_DEPENDENCY_UNAVAILABLE),
        ] {
            assert!(!keep.console_revoked(), "{keep:?}");
        }
        // the 409's detail_code, read from the problem document
        let problem = |d: &str| {
            format!(r#"{{"type":"about:blank","status":409,"code":"fenced","detail_code":"{d}"}}"#)
        };
        assert_eq!(
            problem_detail_of(problem("CON_CREDENTIAL_REVOKED").as_bytes()).as_deref(),
            con::CON_CREDENTIAL_REVOKED.name()
        );
        assert_eq!(
            problem_detail_of(problem("CON_BINDING_STALE").as_bytes()).as_deref(),
            Some("CON_BINDING_STALE")
        );
        assert_eq!(problem_detail_of(br#"{"status":409}"#), None);
        assert_eq!(problem_detail_of(b"not json"), None);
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

    /// A scratch directory removed on drop.
    struct Scratch(std::path::PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// An empty renewal store (its journal holds no binding, so `current` keeps the session's target) and its keys.
    fn renew_store(tag: &str) -> (Scratch, Keys, Arc<RenewStore>) {
        let d = Scratch(std::env::temp_dir().join(format!(
            "nvstx-chan-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        )));
        let _ = std::fs::remove_dir_all(&d.0);
        std::fs::create_dir_all(&d.0).unwrap();
        let store = crate::journal::store::Store::open_settled(&d.0.join("j"), [0x42; 16]).unwrap();
        let j: Arc<Mutex<dyn crate::bootstrap_store::Journal>> = Arc::new(Mutex::new(store));
        let keys: Keys =
            Arc::new(nv_stx_identity::keystore::FileKeyStore::create(d.0.join("k")).unwrap());
        let rs = Arc::new(RenewStore::new(
            j,
            Arc::clone(&keys),
            std::time::Instant::now(),
            0,
        ));
        (d, keys, rs)
    }

    /// The next whole frame of the card's request body other than a PING.
    async fn card_frame(recv: &mut h2::RecvStream, buf: &mut Vec<u8>) -> (FrameHeader, Vec<u8>) {
        match try_card_frame(recv, buf).await {
            Ok(f) => f,
            Err(e) => panic!("the card's body: {e}"),
        }
    }

    /// [`card_frame`], or what ended the card's body (an h2 error or its end), with the bytes still buffered.
    async fn try_card_frame(
        recv: &mut h2::RecvStream,
        buf: &mut Vec<u8>,
    ) -> Result<(FrameHeader, Vec<u8>), String> {
        loop {
            if buf.len() >= HEADER_LEN {
                let mut h = [0u8; HEADER_LEN];
                h.copy_from_slice(buf.get(..HEADER_LEN).unwrap());
                let header = FrameHeader::decode(&h, DEFAULT_MAX_FRAME_BODY).unwrap();
                let end = HEADER_LEN + usize::try_from(header.body_len).unwrap();
                if buf.len() >= end {
                    let body = buf.get(HEADER_LEN..end).unwrap().to_vec();
                    buf.drain(..end);
                    if header.frame_type == FrameType::Ping {
                        continue;
                    }
                    return Ok((header, body));
                }
            }
            let chunk = match recv.data().await {
                None => return Err(format!("ended, {} bytes buffered", buf.len())),
                Some(Err(e)) => return Err(format!("{e:?}, {} bytes buffered", buf.len())),
                Some(Ok(c)) => c,
            };
            let _ = recv.flow_control().release_capacity(chunk.len());
            buf.extend_from_slice(&chunk);
        }
    }

    /// The card's two frames after a release: the notice (header, body), then the GOAWAY (header, body).
    type NoticeFrames = (FrameHeader, Vec<u8>, FrameHeader, Vec<u8>);

    /// One session against an h2 console double that answers the POST and HELLO, waits for the card to be connected,
    /// then (with `release`) asks the card's state for a release: the frames the card sent after HELLO (`None` for a
    /// quiet 300 ms) and how the session closed. Without `release` the console ends its body after the quiet wait.
    /// With `racing_request` the console queues a console REQUEST just before the release, in the same wakeup.
    fn session(release: bool, racing_request: bool) -> (Option<NoticeFrames>, Close) {
        let (_d, keys, renew) = renew_store(match (release, racing_request) {
            (false, _) => "quiet",
            (true, false) => "rel",
            (true, true) => "race",
        });
        let t = target();
        let state = Arc::new(ChannelState::default());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let a = ack(&t);
        rt.block_on(async move {
            let (card_io, console_io) = tokio::io::duplex(1 << 20);
            let st = Arc::clone(&state);
            let console = tokio::spawn(async move {
                let mut conn = h2::server::handshake(console_io).await.unwrap();
                let (req, mut respond) = conn.accept().await.unwrap().unwrap();
                tokio::spawn(async move { while conn.accept().await.is_some() {} });
                let mut recv = req.into_body();
                let ok = http::Response::builder()
                    .status(200)
                    .header(http::header::CONTENT_TYPE, CHANNEL_CONTENT_TYPE)
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(ok, false).unwrap();
                let mut buf = Vec::new();
                let (hello, _) = card_frame(&mut recv, &mut buf).await;
                assert_eq!(hello.frame_type, FrameType::Hello);
                send.send_data(
                    frame(FrameType::HelloAck, 0, 0, &a.encode().unwrap()).unwrap(),
                    false,
                )
                .unwrap();
                while !st.is_connected() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                if !release {
                    // the card sends nothing on its own while its binding is held (the heartbeat is 30 s away)
                    let quiet = tokio::time::timeout(
                        Duration::from_millis(300),
                        card_frame(&mut recv, &mut buf),
                    )
                    .await;
                    assert!(quiet.is_err(), "the card sent {:?}", quiet.map(|f| f.0));
                    send.send_data(Bytes::new(), true).unwrap();
                    return None;
                }
                if racing_request {
                    // a REQUEST on the console's first odd stream, with no await before the release: both are ready
                    // when the card's session is next polled
                    send.send_data(frame(FrameType::Request, 0, 1, &[0xA0]).unwrap(), false)
                        .unwrap();
                }
                st.release(ReleaseReason::Removed);
                // every frame up to the end of the card's body, so a lost notice shows what did arrive
                let mut got = Vec::new();
                let end = loop {
                    match try_card_frame(&mut recv, &mut buf).await {
                        Ok(f) => got.push(f),
                        Err(e) => break e,
                    }
                };
                let types: Vec<_> = got.iter().map(|f| f.0.frame_type).collect();
                assert_eq!(got.len(), 2, "the card sent {types:?}, then: {end}");
                assert!(
                    end.starts_with("ended"),
                    "the card's body ended cleanly: {end}"
                );
                // a conforming console ends its own side after the card's GOAWAY
                send.send_data(Bytes::new(), true).unwrap();
                let mut got = got.into_iter();
                let (first, first_body) = got.next().unwrap();
                let (last, last_body) = got.next().unwrap();
                Some((first, first_body, last, last_body))
            });
            let (client, conn) = h2::client::handshake(card_io).await.unwrap();
            tokio::spawn(conn);
            let close = exchange_over_state(client, &t, &keys, renew, None, &state).await;
            (console.await.unwrap(), close)
        })
    }

    /// SEAM-23 §3.7.3 and §3.13, the card's half of the unregister's close. DENY (the paired control): with no release
    /// the connected card sends no REQUEST, and the session ends only when the console ends it. ALLOW: a release in the
    /// session sends exactly one card-originated REQUEST on the first even stream, `ChannelOp::Named`
    /// `con.binding.released` with body `{1: 3}` (removed), key 7 Observe, the binding's generations and no operation
    /// key, then `GOAWAY(CON_BINDING_STALE)` ending the card's body, and the session closes `Released`.
    #[test]
    fn a_release_sends_con_binding_released_then_goaway() {
        let (seen, close) = session(false, false);
        assert!(seen.is_none());
        assert_eq!(
            close,
            Close::Ended,
            "DENY: no release, no close by the card"
        );

        let (seen, close) = session(true, false);
        let (h1, b1, last, last_body) = seen.expect("the card's frames");
        assert_eq!(close, Close::Released);
        assert_eq!((close.cause(), close.code()), ("released", 0));
        assert_eq!((h1.frame_type, h1.stream_id), (FrameType::Request, 2));
        let req = ChannelRequest::decode(&b1).unwrap();
        assert_eq!(req.op, ChannelOp::Named(BINDING_RELEASED_OP.to_owned()));
        assert_eq!(req.seq, NonZeroU64::MIN);
        assert_eq!(req.action_group, ActionGroup::Observe);
        assert_eq!(req.operation_key, None);
        let t = target();
        assert_eq!(
            (
                req.target,
                req.binding_generation,
                req.credential_generation
            ),
            (t.node_id, t.g, t.credential_generation)
        );
        let BodyDescriptor::Inline(body) = &req.body else {
            panic!("an inline body: {:?}", req.body);
        };
        assert_eq!(body.as_slice(), [0xA1, 0x01, 0x03], "{{1: 3}}");
        assert_eq!(
            BindingReleased::decode(body).unwrap().reason,
            ReleaseReason::Removed
        );
        assert_eq!((last.frame_type, last.stream_id), (FrameType::GoAway, 0));
        assert_eq!(last.flags & FLAG_END_STREAM, FLAG_END_STREAM);
        assert_eq!(
            GoAway::decode(&last_body).unwrap().reason,
            con::CON_BINDING_STALE.get()
        );
    }

    /// SEAM-23 INV-CON-16 (review MED-1): a console REQUEST that is ready in the same wakeup as the release is never
    /// acted on. The session's select is biased to the release arm, so the card's only frames are the notice and the
    /// GOAWAY (`session` asserts exactly two), with no RESPONSE or SESSION_ERROR to the request. Repeated, because an
    /// unbiased select picks a ready arm at random.
    #[test]
    fn a_request_racing_the_release_is_never_answered() {
        for _ in 0..8 {
            let (seen, close) = session(true, true);
            let (h1, b1, last, _) = seen.expect("the card's frames");
            assert_eq!(close, Close::Released);
            assert_eq!((h1.frame_type, h1.stream_id), (FrameType::Request, 2));
            assert_eq!(
                ChannelRequest::decode(&b1).unwrap().op,
                ChannelOp::Named(BINDING_RELEASED_OP.to_owned())
            );
            assert_eq!(last.frame_type, FrameType::GoAway);
        }
    }

    /// The task half: a released task never dials again (it ends at once, `Released`); PRESERVE, the paired control:
    /// the same task without a release keeps retrying an unreachable console and does not end.
    #[test]
    fn a_released_channel_task_ends_and_never_redials() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut t = target();
        // port 1 on loopback refuses at once: the attempt fails fast with no console
        t.console_url = "https://127.0.0.1:1".to_owned();
        let fast = ChannelTiming {
            backoff_base: Duration::from_millis(5),
            backoff_cap: Duration::from_millis(20),
            ..ChannelTiming::PRODUCTION
        };

        let (_d, keys, renew) = renew_store("task-held");
        let held = Arc::new(ChannelState::default());
        let down = super::super::data_stack::DataStack::new(Arc::new(|| false));
        let task = run(
            t.clone(),
            keys,
            fast,
            Arc::clone(&held),
            renew,
            None,
            None,
            Arc::clone(&down),
        );
        let ended =
            rt.block_on(async { tokio::time::timeout(Duration::from_millis(300), task).await });
        assert!(
            ended.is_err(),
            "PRESERVE: a held binding's task keeps retrying"
        );
        assert_ne!(held.last_close(), Some(Close::Released));
        assert!(held.last_close().is_some(), "it attempted");

        let (_d2, keys, renew) = renew_store("task-released");
        let released = Arc::new(ChannelState::default());
        released.release(ReleaseReason::Removed);
        let task = run(
            t,
            keys,
            fast,
            Arc::clone(&released),
            renew,
            None,
            None,
            down,
        );
        let ended = rt.block_on(async { tokio::time::timeout(Duration::from_secs(5), task).await });
        assert!(ended.is_ok(), "a released task ends");
        assert_eq!(released.last_close(), Some(Close::Released));
    }

    /// One frame the card sent: its header and body.
    type CardFrame = (FrameHeader, Vec<u8>);

    /// S2.4 (EX-D1-02): one session of a card in `Development` at 2 against an h2 console double that answers the POST
    /// and HELLO and waits for the card to be connected. With `stale_hello` the HELLO was read before the enable
    /// (`Production` at 1); otherwise it is current and, after a quiet 300 ms, the console disables the card's
    /// development mode locally. The HELLO's (mode, epoch), every frame the card sent after it until its body ended,
    /// and how the session closed.
    fn mode_session(stale_hello: bool) -> ((ModeCode, u64), Vec<CardFrame>, Close) {
        use crate::devmode::tests::{ROOT, dev_card, request, tmp};
        let (_d, keys, renew) = renew_store(if stale_hello { "mode-stale" } else { "mode" });
        let dd = tmp("chan-mode");
        let dc = dev_card(&dd.0, true);
        let before = with_mode(target(), Some(&dc.dev));
        dc.dev.enable(ROOT, &request(Some("nvme1n1p1"))).unwrap();
        let t = if stale_hello {
            before
        } else {
            with_mode(target(), Some(&dc.dev))
        };
        let a = ack(&t);
        let state = Arc::new(ChannelState::default());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dev = Arc::clone(&dc.dev);
        let (sent, frames, close) = rt.block_on(async move {
            let (card_io, console_io) = tokio::io::duplex(1 << 20);
            let st = Arc::clone(&state);
            let console = tokio::spawn(async move {
                let mut conn = h2::server::handshake(console_io).await.unwrap();
                let (req, mut respond) = conn.accept().await.unwrap().unwrap();
                tokio::spawn(async move { while conn.accept().await.is_some() {} });
                let mut recv = req.into_body();
                let ok = http::Response::builder()
                    .status(200)
                    .header(http::header::CONTENT_TYPE, CHANNEL_CONTENT_TYPE)
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(ok, false).unwrap();
                let mut buf = Vec::new();
                let (h, body) = card_frame(&mut recv, &mut buf).await;
                assert_eq!(h.frame_type, FrameType::Hello);
                let hello = Hello::decode(&body).unwrap();
                send.send_data(
                    frame(FrameType::HelloAck, 0, 0, &a.encode().unwrap()).unwrap(),
                    false,
                )
                .unwrap();
                while !st.is_connected() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                if !stale_hello {
                    // PRESERVE: an unchanged mode sends nothing (the heartbeat is 30 s away)
                    let quiet = tokio::time::timeout(
                        Duration::from_millis(300),
                        card_frame(&mut recv, &mut buf),
                    )
                    .await;
                    assert!(quiet.is_err(), "the card sent {:?}", quiet.map(|f| f.0));
                    dev.disable(ROOT, "s2.4 unit").unwrap();
                }
                let mut got = Vec::new();
                while let Ok(f) = try_card_frame(&mut recv, &mut buf).await {
                    got.push(f);
                }
                // the card's stream may already be reset (below): ending this side then fails, harmlessly
                let _ = send.send_data(Bytes::new(), true);
                ((hello.mode, hello.development_epoch.get()), got)
            });
            let (client, conn) = h2::client::handshake(card_io).await.unwrap();
            tokio::spawn(conn);
            let origin = Origin::of(&t.console_url).unwrap();
            let mut renewal = Renewal::new(renew, ChannelTiming::PRODUCTION);
            let close = exchange(
                client,
                &t,
                &origin,
                &state,
                &keys,
                &mut renewal,
                Some(&dc.dev),
                None,
                None,
            )
            .await;
            let (sent, got) = console.await.unwrap();
            (sent, got, close)
        });
        (sent, frames, close)
    }

    /// S2.4 (EX-D1-02), the card's half of "epoch change invalidates session". ALLOW (the paired control): a session
    /// whose HELLO is current stays up and sends nothing. DENY: a local disable mid-session ends it,
    /// `Close::ModeChanged` (cause `mode_changed`), and the card's body ends; an enable that landed between the HELLO's
    /// read and the session (its HELLO says `Production` at 1) ends it the same way at once. Nothing but the card's
    /// `GOAWAY(CON_SESSION_SUPERSEDED)` may reach the console: as on the data-stack close, the session's handles are
    /// dropped on return, and h2 discards the queued frame with the stream's `RST_STREAM(CANCEL)`, which the console
    /// reads as the session's end.
    #[test]
    fn a_durable_mode_change_ends_the_session() {
        for stale_hello in [false, true] {
            let (sent, frames, close) = mode_session(stale_hello);
            let want = if stale_hello {
                (ModeCode::Production, 1)
            } else {
                (ModeCode::Development, 2)
            };
            assert_eq!(sent, want, "the HELLO (stale_hello {stale_hello})");
            assert_eq!(close, Close::ModeChanged, "stale_hello {stale_hello}");
            assert_eq!((close.cause(), close.code()), ("mode_changed", 0));
            for (h, body) in &frames {
                assert_eq!(h.frame_type, FrameType::GoAway, "stale_hello {stale_hello}");
                assert_eq!(
                    GoAway::decode(body).unwrap().reason,
                    con::CON_SESSION_SUPERSEDED.get()
                );
            }
            assert!(
                frames.len() <= 1,
                "stale_hello {stale_hello}: {} frames",
                frames.len()
            );
        }
    }

    /// S2.4 (EX-D1-02), the reconnect storm guard: a `ModeChanged` close redials at once only when the node's (mode,
    /// epoch) now differs from the HELLO just sent; the same value, or no development-mode state, takes the backoff.
    #[test]
    fn a_mode_change_reconnects_at_once_only_on_a_new_value() {
        let e = |n: u64| NonZeroU64::new(n).unwrap();
        let sent = (ModeCode::Development, e(2));
        assert!(mode_reconnect_now(
            sent,
            Some((ModeCode::ProductionIneligible, e(3)))
        ));
        assert!(mode_reconnect_now(
            sent,
            Some((ModeCode::Development, e(4)))
        ));
        assert!(!mode_reconnect_now(sent, Some(sent)));
        assert!(!mode_reconnect_now(sent, None));
    }

    /// The console's side of [`h2_session`]: the card's request body it reads, and its response body it writes.
    type ConsoleEnd = (h2::RecvStream, h2::SendStream<Bytes>);

    /// A card [`Session`] over a real h2 stream with h2's DEFAULT windows on both ends (65,535 bytes for the stream and
    /// the connection: the agent's client builder sets none, nor does the console's server builder), and the console's
    /// end of it. The console's connection is driven; nothing reads the card's body until the test does.
    async fn h2_session() -> (Session, ConsoleEnd) {
        let (card_io, console_io) = tokio::io::duplex(1 << 20);
        let console = tokio::spawn(async move {
            let mut conn = h2::server::handshake(console_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            tokio::spawn(async move { while conn.accept().await.is_some() {} });
            let ok = http::Response::builder()
                .status(200)
                .header(http::header::CONTENT_TYPE, CHANNEL_CONTENT_TYPE)
                .body(())
                .unwrap();
            let send = respond.send_response(ok, false).unwrap();
            (req.into_body(), send)
        });
        let (client, conn) = h2::client::handshake(card_io).await.unwrap();
        tokio::spawn(conn);
        let mut client = client.ready().await.unwrap();
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://console.test/v1/channel")
            .body(())
            .unwrap();
        let (resp, send) = client.send_request(req, false).unwrap();
        let resp = resp.await.unwrap();
        let s = Session {
            send,
            recv: resp.into_body(),
            buf: Vec::new(),
            unsent: 0,
            devmode: None,
            packages: None,
            data_stack: None,
            mode_watch: None,
            core_watch: None,
        };
        (s, console.await.unwrap())
    }

    /// The bytes of chunk `i` of the test's core: a pattern no two neighbouring chunks share.
    fn core_chunk(i: u64) -> Vec<u8> {
        (0..61_440u64).map(|j| ((i * 7 + j) % 251) as u8).collect()
    }

    /// The RESPONSE `dev.dumps.fetch` answers for chunk `i` (`dev::dumps`' shape: 200, the `DevDumpChunk` inline).
    fn fetch_response(i: u64, chunks: u64) -> Vec<u8> {
        use nv_stx_console_proto::envelope::DevDumpChunk;
        let chunk = DevDumpChunk {
            offset: i * 61_440,
            data: core_chunk(i),
            total: chunks * 61_440,
            sha256: (i == 0).then_some([0x5A; 32]),
            critical_keys: Vec::new(),
        };
        ChannelResponse {
            request_id: RequestId::from_bytes([0x33; 16]).unwrap(),
            http_status: 200,
            error: None,
            headers: Vec::new(),
            operation_id: None,
            body: BodyDescriptor::Inline(chunk.encode().unwrap()),
            critical_keys: Vec::new(),
        }
        .encode()
        .unwrap()
    }

    /// The next whole frame of the card's body other than a PING, the console's frame reader's way, except that it
    /// returns no window: `owed` counts the bytes the caller must still release.
    async fn read_holding_window(
        recv: &mut h2::RecvStream,
        buf: &mut Vec<u8>,
        owed: &mut usize,
    ) -> Result<(FrameHeader, Vec<u8>), String> {
        loop {
            if buf.len() >= HEADER_LEN {
                let mut h = [0u8; HEADER_LEN];
                h.copy_from_slice(buf.get(..HEADER_LEN).unwrap());
                let header = FrameHeader::decode(&h, DEFAULT_MAX_FRAME_BODY).unwrap();
                let end = HEADER_LEN + usize::try_from(header.body_len).unwrap();
                if buf.len() >= end {
                    let body = buf.get(HEADER_LEN..end).unwrap().to_vec();
                    buf.drain(..end);
                    if header.frame_type == FrameType::Ping {
                        continue;
                    }
                    return Ok((header, body));
                }
            }
            let chunk = match recv.data().await {
                None => return Err(format!("ended, {} bytes buffered", buf.len())),
                Some(Err(e)) => return Err(format!("{e:?}, {} bytes buffered", buf.len())),
                Some(Ok(c)) => c,
            };
            *owed += chunk.len();
            buf.extend_from_slice(&chunk);
        }
    }

    /// One `dev.dumps.fetch` of `chunks` chunks and then one frame of 250,000 bytes (larger than the whole window), each
    /// answered through [`Session::respond`] over [`h2_session`] (default windows). The console asks one REQUEST at a
    /// time, as `nv-stxctl dev sessions dumps fetch` does, and reads every RESPONSE whole. With `late_window` it returns
    /// the window of a RESPONSE only just after it sent the next REQUEST, so that REQUEST reaches the card while its
    /// send capacity is still below one RESPONSE (a WINDOW_UPDATE that lags on the link); without it, it returns window
    /// as it reads, as the console's frame reader does. The card's close (the chunk, the frame's size, the cause) is
    /// the `Err`.
    fn fetch_over_default_windows(chunks: u64, late_window: bool) -> Result<(), String> {
        use nv_stx_console_proto::envelope::DevDumpChunk;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (mut s, (mut card_body, mut console_send)) = h2_session().await;
            let big: Vec<u8> = (0..250_000u32).map(|i| (i % 253) as u8).collect();
            let want_big = big.clone();
            let console = tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut owed = 0usize;
                let mut core = Vec::new();
                for i in 0..=chunks {
                    // the console's REQUEST for chunk i on its next odd stream
                    let stream = 2 * i + 1;
                    console_send
                        .send_data(
                            frame(FrameType::Request, 0, stream, &[0xA0]).unwrap(),
                            false,
                        )
                        .unwrap();
                    if late_window || owed > 0 {
                        // the REQUEST leaves first; the window of the previous RESPONSE follows it
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                    if owed > 0 {
                        let _ = card_body.flow_control().release_capacity(owed);
                        owed = 0;
                    }
                    let mut held = 0usize;
                    // the frame larger than the window can only arrive with window returned as it is read
                    let got = if late_window && i < chunks {
                        read_holding_window(&mut card_body, &mut buf, &mut held).await
                    } else {
                        try_card_frame(&mut card_body, &mut buf).await
                    };
                    owed += held;
                    let (h, body) = got.map_err(|e| format!("chunk {i}: the card's body {e}"))?;
                    if (h.frame_type, h.stream_id) != (FrameType::Response, stream) {
                        return Err(format!(
                            "chunk {i}: {:?} on stream {}",
                            h.frame_type, h.stream_id
                        ));
                    }
                    if i == chunks {
                        assert_eq!(
                            body, want_big,
                            "the frame larger than the window arrived whole"
                        );
                        break;
                    }
                    let r = ChannelResponse::decode(&body).unwrap();
                    assert_eq!(r.http_status, 200);
                    let BodyDescriptor::Inline(b) = r.body else {
                        panic!("an inline body: {:?}", r.body);
                    };
                    let c = DevDumpChunk::decode(&b).unwrap();
                    assert_eq!((c.offset, c.total), (i * 61_440, chunks * 61_440));
                    core.extend(c.data);
                }
                Ok::<_, String>(core)
            });
            for i in 0..=chunks {
                let Ok(Some((h, _))) = s.next(DEFAULT_MAX_FRAME_BODY).await else {
                    return Err(format!("chunk {i}: no console REQUEST"));
                };
                assert_eq!(h.frame_type, FrameType::Request);
                let out = if i < chunks {
                    fetch_response(i, chunks)
                } else {
                    big.clone()
                };
                if let Err(c) = s.respond(h.stream_id, &out, Duration::from_secs(10)).await {
                    console.abort();
                    return Err(format!(
                        "chunk {i} of {chunks} ({} bytes): the session closed {} ({c:?})",
                        out.len(),
                        c.cause()
                    ));
                }
            }
            let core = console.await.unwrap()?;
            let want: Vec<u8> = (0..chunks).flat_map(core_chunk).collect();
            assert_eq!(core.len(), usize::try_from(chunks * 61_440).unwrap());
            assert!(core == want, "the fetched core differs from the card's");
            Ok(())
        })
    }

    /// ALLOW, the 22 November 2026 card failure (`nvcc/1 channel closed`, cause `backpressure`, during `nv-stxctl dev
    /// sessions dumps fetch`): each 61,440-byte chunk is one RESPONSE frame of about 61.5 KB, close to h2's default
    /// 65,535-byte window. A 6.4 MB fetch (104 chunks) and one 250,000-byte frame arrive whole and in order over default
    /// windows, both with a console that returns window as it reads and with one whose window lags its next REQUEST;
    /// the session never closes `backpressure`.
    #[test]
    fn a_multi_megabyte_dumps_fetch_is_answered_whole_over_default_h2_windows() {
        let failed: Vec<String> = [false, true]
            .into_iter()
            .filter_map(|late_window| {
                fetch_over_default_windows(104, late_window)
                    .err()
                    .map(|e| format!("late_window {late_window}: {e}"))
            })
            .collect();
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// DENY: a console that never returns window (it reads nothing, so its h2 sends no WINDOW_UPDATE) still closes the
    /// session `backpressure`: the first RESPONSE fits the default window, the second waits for the bound and no
    /// longer, then the session closes with the frame's sizes. PRESERVE: small session frames (PONG) are queued past the
    /// window exactly as before, up to [`OUTGOING_LIMIT`], and the next one closes `backpressure` at once.
    #[test]
    fn a_console_that_returns_no_window_still_closes_backpressure() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (mut s, _console) = h2_session().await;
            let out = fetch_response(0, 2);
            s.respond(1, &out, Duration::from_millis(200))
                .await
                .unwrap();
            let start = Instant::now();
            let c = s
                .respond(3, &out, Duration::from_millis(200))
                .await
                .unwrap_err();
            let waited = start.elapsed();
            assert_eq!(c.cause(), "backpressure", "{c:?}");
            assert!(
                waited >= Duration::from_millis(200) && waited < Duration::from_secs(5),
                "the RESPONSE waited {waited:?} for window, bounded by 200 ms"
            );
            let Close::Backpressure(b) = c else {
                panic!("{c:?}");
            };
            let len = HEADER_LEN + out.len();
            assert_eq!(
                (b.frame_type, b.frame_len, b.capacity),
                (FrameType::Response, len, 0)
            );
            // the default window's last 65,535 - len bytes went out; the rest of the frame waited, and nothing more
            assert_eq!(b.queued, 2 * len - 65_535, "{b:?}");
            assert!(b.waited_ms >= 200, "{b:?}");

            let (mut s, _console) = h2_session().await;
            let pong = [0u8; PING_BODY_LEN];
            let len = HEADER_LEN + PING_BODY_LEN;
            let mut queued = 0usize;
            let c = loop {
                match s.send_frame(FrameType::Pong, 0, &pong) {
                    Ok(()) => queued += len,
                    Err(c) => break c,
                }
                assert!(queued <= 1 << 20, "no close after {queued} bytes");
            };
            assert_eq!(c.cause(), "backpressure", "{c:?}");
            let Close::Backpressure(b) = c else {
                panic!("{c:?}");
            };
            assert_eq!(
                (b.frame_type, b.frame_len, b.waited_ms),
                (FrameType::Pong, len, 0)
            );
            assert!(b.queued > OUTGOING_LIMIT && b.capacity < len, "{b:?}");
            // the whole default window, then at most OUTGOING_LIMIT past it
            assert!(
                queued > 65_535 - len && queued <= 65_535 + OUTGOING_LIMIT,
                "{queued} bytes queued before the close"
            );
        });
    }
}
