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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use bytes::Bytes;
use h2::{RecvStream, SendStream};
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::binding::ConsoleRole;
use nv_stx_console_proto::cbor::BodyError;
use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelOp, ChannelRequest, ChannelResponse, RENEW_OP, RENEW_TTL_MS,
    RenewRequest, RenewResponse,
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
use super::console::renew::RenewStore;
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
    let s = d.state();
    (
        mode_code(s.mode),
        NonZeroU64::new(s.epoch.get()).unwrap_or(NonZeroU64::MIN),
    )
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
    /// A renewed credential is durable: the card closed with `GOAWAY` to reconnect with it at once (RN-7 step 4).
    Renewed,
    /// The renewal in flight had no RESPONSE within `RENEW_TTL_MS`: the card closed with `GOAWAY`; the task reconnects
    /// with the normal backoff and the next session renews at once (the RN-5 retry).
    RenewTimeout,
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
            Close::Renewed => "renewed",
            Close::RenewTimeout => "renew_timeout",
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
        readiness: Readiness {
            management_ready: true,
            data_ready: false,
            roles: Vec::new(),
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
pub(crate) async fn run(
    t: ChannelTarget,
    keys: Keys,
    timing: ChannelTiming,
    state: Arc<ChannelState>,
    renew: Arc<RenewStore>,
    devmode: Option<Arc<crate::devmode::DevMode>>,
    packages: Option<Arc<PackageHost>>,
) {
    let mut t = t;
    // RN-7: f is drawn once for this binding generation (the task's)
    let mut renewal = Renewal::new(renew, timing);
    let mut failures: u32 = 0;
    loop {
        if let Some(fresh) = renewal.store.current(t.binding_id) {
            t = fresh;
        }
        // T6a: every HELLO reports the mode and epoch as they are at this attempt, and (WP-D1-03 T6a) the core's facts
        t = with_mode(t, devmode.as_deref());
        t = with_core(t, packages.as_deref());
        let close = attempt(
            &t,
            &keys,
            &state,
            &mut renewal,
            devmode.as_ref(),
            packages.as_ref(),
        )
        .await;
        let was_up = state.is_connected();
        state.set(false);
        state.closed(close);
        if close == Close::Renewed {
            // RN-7 step 4: reconnect at once with the new credential
            tracing::info!(
                binding_generation = t.g.get(),
                "nvcc/1 channel closed to reconnect with the renewed credential"
            );
            failures = 0;
            continue;
        }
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
async fn attempt(
    t: &ChannelTarget,
    keys: &Keys,
    state: &ChannelState,
    renewal: &mut Renewal,
    devmode: Option<&Arc<crate::devmode::DevMode>>,
    packages: Option<&Arc<PackageHost>>,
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
    let close = tokio::select! {
        _ = &mut conn => return Close::Ended,
        c = exchange(client, t, &origin, state, keys, renewal, devmode, packages) => c,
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
        devmode: devmode.cloned(),
        packages: packages.cloned(),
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
    let Some(origin) = Origin::of(&t.console_url) else {
        return Close::Config;
    };
    let state = ChannelState::default();
    let mut renewal = Renewal::new(renew, ChannelTiming::PRODUCTION);
    exchange(
        client,
        t,
        &origin,
        &state,
        keys,
        &mut renewal,
        // E1's e2e serves the upload routes only; no development-mode state (the card is in Production)
        None,
        packages.as_ref(),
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
                self.send.send_reset(h2::Reason::CANCEL);
                return Err(Close::Backpressure);
            }
        }
        // the session is one h2 stream: only GOAWAY and SESSION_ERROR end it; a per-stream RESPONSE's
        // FLAG_END_STREAM ends its nvcc stream only
        let end = flags & FLAG_END_STREAM != 0
            && matches!(frame_type, FrameType::GoAway | FrameType::SessionError);
        self.send.send_data(f, end).map_err(|_| Close::Ended)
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
        self.heartbeat(hb, &ack, t, keys, renewal).await
    }

    /// The session after HELLO_ACK: PING every `hb` ms, PONG every PING, dead after 3 × `hb` of silence; the RN-7
    /// renewal when it is due.
    async fn heartbeat(
        &mut self,
        hb: u64,
        ack: &HelloAck,
        t: &ChannelTarget,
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
        loop {
            tokio::select! {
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
                                let resp = match auth.authorize(&req, received, Instant::now(), (mode, epoch.get())) {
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
                                    Ok(ConsoleOp::Dev(op)) => {
                                        // T6d: the binding as the journal holds it now (this session's view if the
                                        // binding is no longer active), the mode and epoch check 8 just read
                                        let now = renewal.store.current(tt.binding_id);
                                        let ctx = dev::DevContext {
                                            target: now.as_ref().unwrap_or(&tt),
                                            mode,
                                            development_epoch: epoch,
                                            devmode: self.devmode.as_deref(),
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
                                        dispatch::http(
                                            call,
                                            req.request_id,
                                            tt.binding_id,
                                            self.packages.as_ref(),
                                        )
                                        .await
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
                                if let Err(c) =
                                    self.send_frame_on(header.stream_id, FrameType::Response, FLAG_END_STREAM, &out)
                                {
                                    return c;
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
