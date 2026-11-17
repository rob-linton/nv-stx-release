//! S4.21 tasks 3-4: the publisher side of the 30 Hz fast channel (SEAM-18 §3.22; OD-TEL-19 interim path), the parts
//! that need no QUIC stack: the fast-session ticket check, the issuer key slot, the endpoint certificate and its
//! rotation, and the per-tick source. The WebTransport listener itself is [`server`] (feature `quic`).
//!
//! INTERIM (XO rulings 1 and 2 of 15 November 2026; SEAM-13's ticket issuer key and the endpoint PKI come later):
//! - **Issuer key.** nv-stx-agent draws an Ed25519 key per start and keeps it in memory only. Its public key reaches
//!   CP-020 in the management session's routed `DISPATCH` of [`SESSIONS_OPERATION`] (`FastHub::register_issuer`).
//!   The slot holds one key: a newer one replaces it, and the end of the management session clears it
//!   ([`FastHub::clear_issuer`]), so an agent restart invalidates every ticket it issued before.
//! - **Endpoint certificate.** CP-020 draws a self-signed P-256 certificate per start, valid
//!   [`CERT_VALIDITY_S`] (13 days and 1 hour, within the 14-day bound of a pinned WebTransport certificate), and
//!   replaces it, with no restart, once it is [`CERT_ROTATE_AFTER_S`] old (2 days before it expires) on the process's
//!   monotonic clock. Its SHA-256 over the DER bytes is the `endpoint_digest` every ticket binds: a ticket issued
//!   for an earlier certificate is refused `0x0101`. A native client pins the digest from its ticket answer.
//!
//! **Ticket** (`racks-session.v1`, the SEAM-18 §3.22 field table): the text `rst1.<hex payload>.<hex signature>`.
//! The payload is a JSON object with exactly the keys of [`TicketPayload`]; the signature is Ed25519 over
//! [`TICKET_SIGNING_CONTEXT`] followed by the payload bytes as sent, which are verified before they are parsed and
//! never re-encoded. `not_before` and `expires` are nanoseconds on THIS publisher's monotonic clock
//! ([`FastHub::now_ns`], since `publisher_boot`), read by the agent in the same `DISPATCH`: neither side needs a wall
//! clock, and a publisher restart (a new `publisher_boot`) invalidates every earlier ticket. `ticket_id` is 16 bytes
//! from the CSPRNG (the SEAM-02 kind 0x00A4 is not in the agent's mint kinds yet).
//!
//! Ticket text, keys and signatures are S5 (SEAM-18 INV-TEL-07): nothing here logs them or prints them in `Debug`.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{self, KeyPair as _};
use nv_stx_telemetry::live::frames::ProducerBlock;
use nv_stx_types::id::{NamespaceId, PrincipalId, TenantId};
use serde_json::{Value, json};

use crate::baseline::Scope;

#[cfg(feature = "quic")]
pub mod server;

/// The routed operation of `POST /v1/namespaces/{namespace_id}/observability/racks/sessions` (SEAM-17 registry row).
pub const SESSIONS_OPERATION: &str = "namespaces.observability.racks.sessions.create";

/// The unit's environment variable naming the fast listener's one address, `ip:port` or a bare `ip` (feature `quic`;
/// [`listen_addr`]). Unset: no fast listener, and the sessions route answers `ERR_FEATURE_DISABLED`.
pub const ENV_FAST_ADDR: &str = "NVSTX_CP020_FAST_ADDR";

/// The fast listener's SEAM-12 §3.3 registry row (0x0013): `nv-stx-provider@cp-020`, Management plane, UDP/QUIC `h3`,
/// `tls.quic`, class `telemetry`.
pub const LISTENER_NAME: &str = "lb.telemetry.wt";

/// Why an [`ENV_FAST_ADDR`] value is refused. The text names the rule, never the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrError {
    /// Neither `ip:port` nor a bare IP address.
    Unparsable,
    /// The unspecified address (`0.0.0.0`, `::`): never a wildcard (SEAM-12 INV-NET-01).
    Wildcard,
    /// Port 0: never a chosen port (INV-NET-01).
    PortZero,
    /// The registry has no row [`LISTENER_NAME`] with a port (a build defect).
    NoRegistryRow,
}

impl std::fmt::Display for AddrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unparsable => "must be one ip:port or ip address",
            Self::Wildcard => "must name an explicit address, never a wildcard",
            Self::PortZero => "must name a port other than 0",
            Self::NoRegistryRow => "the listener registry has no lb.telemetry.wt port",
        })
    }
}

/// The registry row's default port of the fast listener (7446/udp in SEAM-12 §3.3).
#[must_use]
pub fn default_port() -> Option<u16> {
    nv_stx_net::registry::listener_by_name(LISTENER_NAME).and_then(|l| l.default_port)
}

/// The fast listener's one address from an [`ENV_FAST_ADDR`] value: `ip:port`, or a bare IP address that takes the
/// registry row's port ([`default_port`]). An unspecified address or port 0 is refused (SEAM-12 INV-NET-01).
///
/// # Errors
/// [`AddrError`].
pub fn listen_addr(raw: &str) -> Result<std::net::SocketAddr, AddrError> {
    let addr = match raw.parse::<std::net::SocketAddr>() {
        Ok(a) => a,
        Err(_) => {
            let ip: std::net::IpAddr = raw.parse().map_err(|_| AddrError::Unparsable)?;
            std::net::SocketAddr::new(ip, default_port().ok_or(AddrError::NoRegistryRow)?)
        }
    };
    // SEAM-12 INV-NET-01: one explicit address and port, never a wildcard or a port the kernel chooses
    if addr.ip().is_unspecified() {
        return Err(AddrError::Wildcard);
    }
    if addr.port() == 0 {
        return Err(AddrError::PortZero);
    }
    Ok(addr)
}

/// The ticket text's prefix: `racks-session.v1`, this encoding.
pub const TICKET_PREFIX: &str = "rst1.";

/// The domain separation the ticket signature covers before the payload bytes.
pub const TICKET_SIGNING_CONTEXT: &[u8] = b"nvstx.racks-session.v1\0";

/// A ticket's lifetime: 300 s (SEAM-18 §3.22 [PROPOSED]).
pub const TICKET_LIFETIME_NS: u64 = 300 * 1_000_000_000;

/// The largest payload accepted, in bytes (a hello is at most [`MAX_HELLO`]).
pub const MAX_TICKET_PAYLOAD: usize = 1_024;

/// The largest hello read from the first bidirectional stream.
pub const MAX_HELLO: usize = 4_096;

/// A session that sends no valid hello within 5 s is closed `0x0101` (SEAM-18 §3.22, SEAM-12 OD-NET-22): the upper
/// bound. The listener enforces the shorter [`PREAUTH_DEADLINE`] on the whole pre-authentication phase.
pub const HELLO_DEADLINE: Duration = Duration::from_secs(5);

/// The whole pre-authentication phase of one connection, from the accepted `Incoming` to a verified ticket: the QUIC
/// handshake, the WebTransport `CONNECT` and its acceptance, then the first bidirectional stream and the hello on it
/// (#2566 review MED: an unauthenticated connection never holds anything for longer). Past it a connection that is not
/// established is dropped, and an established session without a verified ticket is closed `0x0101`; neither ever takes
/// a session slot.
pub const PREAUTH_DEADLINE: Duration = Duration::from_secs(2);

// the pre-authentication deadline stays within SEAM-18 §3.22's 5 s hello bound
const _: () = assert!(PREAUTH_DEADLINE.as_millis() <= HELLO_DEADLINE.as_millis());

/// The publication period, 33.333 ms [ARCH] (MVP §16 L1187).
pub const PERIOD_US: u64 = 33_333;

/// The default datagram payload ceiling, 1,100 bytes (SEAM-18 §3.22 [PROPOSED]).
pub const MAX_DATAGRAM: usize = nv_stx_telemetry::live::frames::DEFAULT_MAX_DATAGRAM_PAYLOAD;

/// The fixed ceiling of concurrent fast sessions per publisher; one more is closed `0x0108` ([PROPOSED] for this
/// slice, beside WP-M0-14 P-44's measured ceiling).
pub const MAX_SESSIONS: usize = 64;

/// The most connections at once that have not yet presented a verified ticket (SEAM-12 INV-NET-18: a bounded
/// pre-authentication budget). One more is refused before its handshake. At least [`MAX_SESSIONS`], so a full set of
/// sessions can reconnect at once; each holds its pre-authentication slot for at most [`PREAUTH_DEADLINE`] (plus the
/// 1 s close of a refused session).
pub const MAX_PREAUTH: usize = 2 * MAX_SESSIONS;

const _: () = assert!(MAX_PREAUTH >= MAX_SESSIONS);
/// The endpoint certificate's validity: 13 days from one hour before its creation (13 d 1 h in all, <= 14 days).
pub const CERT_VALIDITY_S: u64 = 13 * 86_400 + 3_600;

/// The certificate's age at which it is replaced: 2 days before it expires (11 d 1 h after notBefore, so 11 days
/// after creation).
pub const CERT_ROTATE_AFTER_S: u64 = 11 * 86_400;

/// The certificate's one DNS name. A native client pins the certificate's digest, never its name.
pub const CERT_DNS_NAME: &str = "racks-fast.cp-020.nv-stx.invalid";

/// The path of the advertised WebTransport URL.
pub const URL_PATH: &str = "/v1/telemetry/racks/fast";

/// The WebTransport application close codes (SEAM-18 §3.22).
pub mod close {
    /// Ticket invalid (signature, issuer key, format, endpoint digest, publisher start, or no hello in time).
    pub const TICKET_INVALID: u32 = 0x0101;
    /// Ticket expired.
    pub const EXPIRED: u32 = 0x0102;
    /// Revoked.
    pub const REVOKED: u32 = 0x0103;
    /// Scope denied (another publisher, a view or shard this publisher does not serve).
    pub const SCOPE_DENIED: u32 = 0x0104;
    /// Origin rejected: every browser session until an origin allowlist exists (XO ruling 3).
    pub const ORIGIN_REJECTED: u32 = 0x0105;
    /// Assignment superseded.
    pub const ASSIGNMENT_SUPERSEDED: u32 = 0x0106;
    /// Publisher draining.
    pub const DRAINING: u32 = 0x0107;
    /// Session ceiling reached.
    pub const CEILING: u32 = 0x0108;
    /// Schema unsupported.
    pub const SCHEMA_UNSUPPORTED: u32 = 0x0109;
    /// Unreliable datagrams unavailable.
    pub const NO_DATAGRAMS: u32 = 0x010A;
}

/// Lowercase hex.
#[must_use]
pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(b.len().saturating_mul(2));
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// Lowercase hex only, even length.
#[must_use]
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|&[h, l]| Some((nibble(h)? << 4) | nibble(l)?))
        .collect()
}

fn unhex_n<const N: usize>(s: &str) -> Option<[u8; N]> {
    <[u8; N]>::try_from(unhex(s)?.as_slice()).ok()
}

/// The issuer key's ID: the first 8 bytes of SHA-256 over the 32-byte Ed25519 public key.
#[must_use]
pub fn key_id(public_key: &[u8; 32]) -> [u8; 8] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, public_key);
    let mut id = [0u8; 8];
    id.copy_from_slice(&d.as_ref()[..8]);
    id
}

/// The signed fields of a `racks-session.v1` ticket (SEAM-18 §3.22 table), as the JSON payload carries them.
#[derive(Clone, PartialEq, Eq)]
pub struct TicketPayload {
    /// 16 random bytes (revocation handle).
    pub ticket_id: [u8; 16],
    /// [`key_id`] of the issuer key.
    pub key_id: [u8; 8],
    /// The principal the agent authorized.
    pub principal: PrincipalId,
    /// The scope's tenant.
    pub tenant: TenantId,
    /// The scope's one namespace.
    pub namespace: NamespaceId,
    /// The publisher this ticket is for.
    pub publisher_id: [u8; 16],
    /// The publisher's start the clock values belong to.
    pub publisher_boot: [u8; 8],
    /// SHA-256 of the publisher's current endpoint certificate.
    pub endpoint_digest: [u8; 32],
    /// Not valid before, ns on the publisher's monotonic clock.
    pub not_before: u64,
    /// Expiry, ns on the publisher's monotonic clock.
    pub expires: u64,
}

impl std::fmt::Debug for TicketPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SEAM-18 INV-TEL-07: the ticket and its revocation handle are S5; only the scope is shown
        f.debug_struct("TicketPayload")
            .field("namespace", &self.namespace.to_text())
            .finish_non_exhaustive()
    }
}

impl TicketPayload {
    /// The payload's JSON bytes: `view` `rack_rollup`, `shards` empty and `client_kind` `native` are the only
    /// values this slice issues.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        json!({
            "v": 1,
            "ticket_id": hex(&self.ticket_id),
            "key_id": hex(&self.key_id),
            "principal": self.principal.to_text(),
            "tenant": self.tenant.to_text(),
            "namespace": self.namespace.to_text(),
            "view": "rack_rollup",
            "publisher_id": hex(&self.publisher_id),
            "publisher_boot": hex(&self.publisher_boot),
            "endpoint_digest": hex(&self.endpoint_digest),
            "shards": [],
            "client_kind": "native",
            "not_before": self.not_before.to_string(),
            "expires": self.expires.to_string(),
        })
        .to_string()
        .into_bytes()
    }
}

/// The ticket text over `payload` signed by `sign` (the issuer's Ed25519 signature over [`TICKET_SIGNING_CONTEXT`] ‖
/// payload).
#[must_use]
pub fn encode_ticket(payload: &[u8], signature: &[u8]) -> String {
    format!("{TICKET_PREFIX}{}.{}", hex(payload), hex(signature))
}

/// The message an issuer signs for `payload`.
#[must_use]
pub fn signing_input(payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(TICKET_SIGNING_CONTEXT.len() + payload.len());
    m.extend_from_slice(TICKET_SIGNING_CONTEXT);
    m.extend_from_slice(payload);
    m
}

/// A ticket the publisher admitted: the scope its datagrams carry and when it expires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admitted {
    /// The one namespace scope of the session.
    pub scope: Scope,
    /// Expiry on the publisher's monotonic clock, ns.
    pub expires: u64,
}

/// The issuer key the publisher accepts: the 32-byte Ed25519 public key and its ID.
#[derive(Clone, Copy, PartialEq, Eq)]
struct IssuerKey {
    public: [u8; 32],
    id: [u8; 8],
}

/// The publisher's clock: monotonic ns since the publisher's start, and Unix seconds for certificate validity only
/// (an untrusted wall clock: a client pins the digest, never the validity). Tests drive a fake one.
pub trait FastClock: Send + Sync {
    /// Monotonic nanoseconds since this publisher started.
    fn mono_ns(&self) -> u64;
    /// Unix seconds (wall clock; only for the certificate's validity fields).
    fn wall_unix_s(&self) -> u64;
}

/// The process's clocks.
#[derive(Debug)]
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    /// A clock whose monotonic zero is now.
    #[must_use]
    pub fn start() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl FastClock for SystemClock {
    fn mono_ns(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "S4.21: only the endpoint certificate's validity fields; no SEAM-06 trusted time in CP-020 yet. The client \
                  pins the digest, and rotation runs on the monotonic clock"
    )]
    fn wall_unix_s(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

/// A clock the test sets (monotonic ns and wall seconds).
#[derive(Debug, Default)]
pub struct ManualClock {
    /// Monotonic ns.
    pub mono: AtomicU64,
    /// Wall seconds.
    pub wall: AtomicU64,
}

impl FastClock for ManualClock {
    fn mono_ns(&self) -> u64 {
        self.mono.load(Ordering::SeqCst)
    }
    fn wall_unix_s(&self) -> u64 {
        self.wall.load(Ordering::SeqCst)
    }
}

/// Where the per-tick producer blocks come from. On main no collector feeds the publisher yet (NVTB intake is a
/// later slice), so the process runs [`NoFastSource`] and every hello-ack says `fast_source: "none"`.
pub trait FastSource: Send + Sync {
    /// Whether a live producer feeds this publisher.
    fn is_live(&self) -> bool;
    /// The blocks of tick `tick` for `scope` only (SEAM-18 INV-TEL-09: never another scope's).
    fn blocks(&self, scope: &Scope, tick: u64) -> Vec<ProducerBlock>;
}

/// No live producer: the fast view is unavailable and the 1 Hz SSE view goes on (task 4).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoFastSource;

impl FastSource for NoFastSource {
    fn is_live(&self) -> bool {
        false
    }
    fn blocks(&self, _: &Scope, _: u64) -> Vec<ProducerBlock> {
        Vec::new()
    }
}

/// The endpoint certificate in use.
pub struct EndpointCert {
    /// DER bytes.
    pub der: Vec<u8>,
    /// The PKCS#8 private key (P-256). Never logged or shown.
    pkcs8: Vec<u8>,
    /// SHA-256 over [`Self::der`]: the `endpoint_digest`.
    pub digest: [u8; 32],
    /// When it was made, monotonic ns.
    pub created_ns: u64,
    /// notBefore and notAfter, Unix seconds.
    pub validity: (u64, u64),
}

impl std::fmt::Debug for EndpointCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndpointCert")
            .field("digest", &hex(&self.digest))
            .field("validity", &self.validity)
            .finish_non_exhaustive()
    }
}

impl EndpointCert {
    /// The PKCS#8 key bytes (for the TLS server only).
    #[must_use]
    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }
}

/// The CSPRNG or a key operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CryptoError;

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ERR_INTERNAL: the fast endpoint's key or certificate could not be made")
    }
}

impl std::error::Error for CryptoError {}

/// A new self-signed P-256 endpoint certificate valid from `wall_s` - 1 h for [`CERT_VALIDITY_S`].
///
/// # Errors
/// [`CryptoError`] when the key cannot be drawn or the signature made.
pub fn make_endpoint_cert(wall_s: u64, created_ns: u64) -> Result<EndpointCert, CryptoError> {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let alg = &signature::ECDSA_P256_SHA256_ASN1_SIGNING;
    let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(alg, &rng).map_err(|_| CryptoError)?;
    let key = signature::EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref()).map_err(|_| CryptoError)?;
    let not_before = wall_s.saturating_sub(3_600);
    let not_after = not_before.saturating_add(CERT_VALIDITY_S);
    let mut serial = [0u8; 16];
    aws_lc_rs::rand::fill(&mut serial).map_err(|_| CryptoError)?;
    serial[0] = (serial[0] & 0x7f) | 0x01; // positive, no leading zero byte
    let tbs = der::tbs(
        &serial,
        not_before,
        not_after,
        key.public_key().as_ref(),
        CERT_DNS_NAME,
    );
    let sig = key.sign(&rng, &tbs).map_err(|_| CryptoError)?;
    let cert = der::certificate(&tbs, sig.as_ref());
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &cert);
    let mut d = [0u8; 32];
    d.copy_from_slice(digest.as_ref());
    Ok(EndpointCert {
        der: cert,
        pkcs8: pkcs8.as_ref().to_vec(),
        digest: d,
        created_ns,
        validity: (not_before, not_after),
    })
}

/// The publisher's fast-channel state: identity of this start, issuer key slot, certificate, source and sessions.
pub struct FastHub {
    publisher_id: [u8; 16],
    boot: [u8; 8],
    url: String,
    clock: Arc<dyn FastClock>,
    issuer: Mutex<Option<IssuerKey>>,
    cert: RwLock<Arc<EndpointCert>>,
    source: Arc<dyn FastSource>,
    sessions: AtomicUsize,
    max_sessions: usize,
    preauth: AtomicUsize,
    max_preauth: usize,
}

impl std::fmt::Debug for FastHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FastHub")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

/// A session slot, freed on drop.
#[derive(Debug)]
pub struct SessionSlot(Arc<FastHub>);

impl Drop for SessionSlot {
    fn drop(&mut self) {
        self.0.sessions.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A pre-authentication slot: held from the accepted `Incoming` until the ticket verifies or the connection ends,
/// freed on drop.
#[derive(Debug)]
pub struct PreAuthSlot(Arc<FastHub>);

impl Drop for PreAuthSlot {
    fn drop(&mut self) {
        self.0.preauth.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Takes one unit of `counter` below `max`; `false` at `max`.
fn take(counter: &AtomicUsize, max: usize) -> bool {
    let mut cur = counter.load(Ordering::SeqCst);
    loop {
        if cur >= max {
            return false;
        }
        match counter.compare_exchange(
            cur,
            cur.saturating_add(1),
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return true,
            Err(c) => cur = c,
        }
    }
}

impl FastHub {
    /// A hub for the endpoint `url`: a random publisher ID and start nonce (interim: SEAM-02 0x00A1 is minted by the
    /// management authority later), and the first certificate.
    ///
    /// # Errors
    /// [`CryptoError`] from the CSPRNG or the certificate.
    pub fn start(
        url: String,
        clock: Arc<dyn FastClock>,
        source: Arc<dyn FastSource>,
    ) -> Result<Self, CryptoError> {
        let mut publisher_id = [0u8; 16];
        let mut boot = [0u8; 8];
        aws_lc_rs::rand::fill(&mut publisher_id).map_err(|_| CryptoError)?;
        aws_lc_rs::rand::fill(&mut boot).map_err(|_| CryptoError)?;
        let cert = make_endpoint_cert(clock.wall_unix_s(), clock.mono_ns())?;
        Ok(Self {
            publisher_id,
            boot,
            url,
            clock,
            issuer: Mutex::new(None),
            cert: RwLock::new(Arc::new(cert)),
            source,
            sessions: AtomicUsize::new(0),
            max_sessions: MAX_SESSIONS,
            preauth: AtomicUsize::new(0),
            max_preauth: MAX_PREAUTH,
        })
    }

    /// The same hub with another session ceiling (tests).
    #[must_use]
    pub fn with_max_sessions(mut self, n: usize) -> Self {
        self.max_sessions = n;
        self
    }

    /// The same hub with another pre-authentication cap (tests).
    #[must_use]
    pub fn with_max_preauth(mut self, n: usize) -> Self {
        self.max_preauth = n;
        self
    }

    /// The session slots in use.
    #[must_use]
    pub fn sessions_in_use(&self) -> usize {
        self.sessions.load(Ordering::SeqCst)
    }

    /// The pre-authentication slots in use.
    #[must_use]
    pub fn preauth_in_use(&self) -> usize {
        self.preauth.load(Ordering::SeqCst)
    }

    /// This publisher's ID.
    #[must_use]
    pub fn publisher_id(&self) -> [u8; 16] {
        self.publisher_id
    }

    /// This start's nonce.
    #[must_use]
    pub fn boot(&self) -> [u8; 8] {
        self.boot
    }

    /// The advertised URL.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Monotonic ns since this publisher started.
    #[must_use]
    pub fn now_ns(&self) -> u64 {
        self.clock.mono_ns()
    }

    /// The source of per-tick blocks.
    #[must_use]
    pub fn source(&self) -> &Arc<dyn FastSource> {
        &self.source
    }

    /// The certificate in use.
    #[must_use]
    pub fn cert(&self) -> Arc<EndpointCert> {
        Arc::clone(&self.cert.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// The current `endpoint_digest`.
    #[must_use]
    pub fn endpoint_digest(&self) -> [u8; 32] {
        self.cert().digest
    }

    /// Replaces the certificate when it is [`CERT_ROTATE_AFTER_S`] old on the monotonic clock. Sessions already open
    /// keep their connection; new handshakes get the new certificate. Returns whether it rotated.
    ///
    /// # Errors
    /// [`CryptoError`]: the old certificate stays (it is still valid for 2 days) and the next check retries.
    pub fn rotate_if_due(&self) -> Result<bool, CryptoError> {
        let now = self.clock.mono_ns();
        let due = self
            .cert()
            .created_ns
            .saturating_add(CERT_ROTATE_AFTER_S.saturating_mul(1_000_000_000));
        if now < due {
            return Ok(false);
        }
        let next = make_endpoint_cert(self.clock.wall_unix_s(), now)?;
        tracing::info!(
            provider = "cp-020",
            endpoint_digest = %hex(&next.digest),
            "fast endpoint: certificate rotated"
        );
        *self.cert.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(next);
        Ok(true)
    }

    /// Accepts `public_key` as the one issuer key (XO ruling 1): a newer agent start's key replaces the older one.
    pub fn register_issuer(&self, public_key: [u8; 32]) {
        let k = IssuerKey {
            id: key_id(&public_key),
            public: public_key,
        };
        let mut slot = self.issuer.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.as_ref() != Some(&k) {
            tracing::info!(
                provider = "cp-020",
                key_id = %hex(&k.id),
                "fast endpoint: ticket issuer key installed"
            );
        }
        *slot = Some(k);
    }

    /// Forgets the issuer key (the management session ended): no ticket verifies until the agent registers again.
    pub fn clear_issuer(&self) {
        *self.issuer.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// The management answer of [`SESSIONS_OPERATION`]: what the agent signs into a ticket.
    #[must_use]
    pub fn describe(&self) -> Value {
        json!({
            "publisher_id": hex(&self.publisher_id),
            "publisher_boot": hex(&self.boot),
            "endpoint_digest": hex(&self.endpoint_digest()),
            "url": self.url,
            "now_ns": self.now_ns().to_string(),
            "max_datagram": MAX_DATAGRAM,
            "period_us": PERIOD_US,
            "fast_source": if self.source.is_live() { "live" } else { "none" },
        })
    }

    /// Takes a session slot, or `None` at the ceiling (close `0x0108`). The listener takes it only after a ticket has
    /// verified.
    #[must_use]
    pub fn try_session(self: &Arc<Self>) -> Option<SessionSlot> {
        take(&self.sessions, self.max_sessions).then(|| SessionSlot(Arc::clone(self)))
    }

    /// Takes a pre-authentication slot, or `None` at the cap ([`MAX_PREAUTH`]): the connection is refused before its
    /// handshake.
    #[must_use]
    pub fn try_preauth(self: &Arc<Self>) -> Option<PreAuthSlot> {
        take(&self.preauth, self.max_preauth).then(|| PreAuthSlot(Arc::clone(self)))
    }

    /// Checks a ticket text at the publisher's `now`: format and signature under the current issuer key first, then
    /// the client kind, the publisher's start, the endpoint digest, the scope and the times. Nothing is parsed before
    /// the signature verifies.
    ///
    /// # Errors
    /// The close code: [`close::TICKET_INVALID`], [`close::EXPIRED`], [`close::SCOPE_DENIED`] or
    /// [`close::ORIGIN_REJECTED`].
    pub fn verify(&self, ticket: &str) -> Result<Admitted, u32> {
        let now = self.clock.mono_ns();
        let issuer = *self.issuer.lock().unwrap_or_else(PoisonError::into_inner);
        verify_ticket(
            ticket,
            issuer.map(|k| k.public).as_ref(),
            &Expect {
                publisher_id: self.publisher_id,
                boot: self.boot,
                endpoint_digest: self.endpoint_digest(),
                now,
            },
        )
    }
}

/// What a ticket must match at the publisher.
struct Expect {
    publisher_id: [u8; 16],
    boot: [u8; 8],
    endpoint_digest: [u8; 32],
    now: u64,
}

fn verify_ticket(ticket: &str, issuer: Option<&[u8; 32]>, want: &Expect) -> Result<Admitted, u32> {
    use close::{EXPIRED, ORIGIN_REJECTED, SCOPE_DENIED, TICKET_INVALID};
    let rest = ticket.strip_prefix(TICKET_PREFIX).ok_or(TICKET_INVALID)?;
    let (p, s) = rest.split_once('.').ok_or(TICKET_INVALID)?;
    if p.len() > MAX_TICKET_PAYLOAD.saturating_mul(2) {
        return Err(TICKET_INVALID);
    }
    let payload = unhex(p).ok_or(TICKET_INVALID)?;
    let sig = unhex(s).ok_or(TICKET_INVALID)?;
    // XO ruling 1: no issuer key installed (none registered yet, or the agent restarted) verifies nothing
    let key = issuer.ok_or(TICKET_INVALID)?;
    signature::UnparsedPublicKey::new(&signature::ED25519, key)
        .verify(&signing_input(&payload), &sig)
        .map_err(|_| TICKET_INVALID)?;
    let v: Value = serde_json::from_slice(&payload).map_err(|_| TICKET_INVALID)?;
    let o = v.as_object().ok_or(TICKET_INVALID)?;
    const KEYS: [&str; 15] = [
        "v",
        "ticket_id",
        "key_id",
        "principal",
        "tenant",
        "namespace",
        "view",
        "publisher_id",
        "publisher_boot",
        "endpoint_digest",
        "shards",
        "client_kind",
        "not_before",
        "expires",
        // reserved for `browser{origin}`; never issued in this slice
        "origin",
    ];
    if o.keys().any(|k| !KEYS.contains(&k.as_str())) || o.get("v") != Some(&json!(1)) {
        return Err(TICKET_INVALID);
    }
    let text = |k: &str| o.get(k).and_then(Value::as_str).ok_or(TICKET_INVALID);
    if text("key_id")? != hex(&key_id(key)) {
        return Err(TICKET_INVALID);
    }
    // XO ruling 3: native clients only until an origin allowlist exists
    if text("client_kind")? != "native" || o.contains_key("origin") {
        return Err(ORIGIN_REJECTED);
    }
    // a ticket of an earlier publisher start or an earlier certificate is not this endpoint's
    if unhex_n::<8>(text("publisher_boot")?) != Some(want.boot)
        || unhex_n::<32>(text("endpoint_digest")?) != Some(want.endpoint_digest)
    {
        return Err(TICKET_INVALID);
    }
    // SEAM-18 INV-TEL-09: one namespace, this publisher, the rack roll-up; no assignment exists to name shards yet
    if unhex_n::<16>(text("publisher_id")?) != Some(want.publisher_id)
        || text("view")? != "rack_rollup"
        || o.get("shards") != Some(&json!([]))
    {
        return Err(SCOPE_DENIED);
    }
    let tenant = TenantId::parse_text(text("tenant")?).map_err(|_| TICKET_INVALID)?;
    let namespace = NamespaceId::parse_text(text("namespace")?).map_err(|_| TICKET_INVALID)?;
    PrincipalId::parse_text(text("principal")?).map_err(|_| TICKET_INVALID)?;
    unhex_n::<16>(text("ticket_id")?).ok_or(TICKET_INVALID)?;
    let scope = Scope {
        tenant: *tenant.as_bytes(),
        namespace: *namespace.as_bytes(),
    };
    if !scope.is_namespace_scope() {
        return Err(SCOPE_DENIED);
    }
    let dec = |k: &str| {
        let t = text(k)?;
        if t.is_empty() || !t.bytes().all(|c| c.is_ascii_digit()) {
            return Err(TICKET_INVALID);
        }
        t.parse::<u64>().map_err(|_| TICKET_INVALID)
    };
    let (not_before, expires) = (dec("not_before")?, dec("expires")?);
    if expires <= not_before || expires - not_before > TICKET_LIFETIME_NS {
        return Err(TICKET_INVALID);
    }
    if want.now < not_before {
        return Err(TICKET_INVALID);
    }
    if want.now >= expires {
        return Err(EXPIRED);
    }
    Ok(Admitted { scope, expires })
}

/// The hello on the first bidirectional stream: `{"type":"hello","ticket":…,"schemas":[…],"require_unreliable":…}`
/// and, for browsers, `client_kind`. Returns the ticket text.
///
/// # Errors
/// [`close::TICKET_INVALID`] for a message that is not a hello, [`close::SCHEMA_UNSUPPORTED`] without `nvtf.1`,
/// [`close::ORIGIN_REJECTED`] for a browser hello.
pub fn parse_hello(raw: &[u8]) -> Result<String, u32> {
    let v: Value = serde_json::from_slice(raw).map_err(|_| close::TICKET_INVALID)?;
    if v.get("type").and_then(Value::as_str) != Some("hello") {
        return Err(close::TICKET_INVALID);
    }
    if v.get("client_kind").is_some_and(|k| k != "native") {
        return Err(close::ORIGIN_REJECTED);
    }
    let ticket = v
        .get("ticket")
        .and_then(Value::as_str)
        .ok_or(close::TICKET_INVALID)?;
    let nvtf = v
        .get("schemas")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|s| s == "nvtf.1"));
    if !nvtf {
        return Err(close::SCHEMA_UNSUPPORTED);
    }
    Ok(ticket.to_owned())
}

/// The management answer for [`SESSIONS_OPERATION`]: the body is exactly `{"issuer_key": <64 hex>}`. The key is
/// installed and the hub described.
///
/// # Errors
/// `None` for a body that does not parse.
#[must_use]
pub fn sessions_answer(hub: &FastHub, body: &[u8]) -> Option<Value> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let o = v.as_object()?;
    if o.len() != 1 {
        return None;
    }
    let key = unhex_n::<32>(o.get("issuer_key")?.as_str()?)?;
    hub.register_issuer(key);
    Some(hub.describe())
}

/// Minimal DER for the one self-signed certificate shape CP-020 makes.
mod der {
    fn len(out: &mut Vec<u8>, n: usize) {
        if n < 0x80 {
            out.push(u8::try_from(n).unwrap_or(0));
        } else {
            let b = n.to_be_bytes();
            let skip = b.iter().take_while(|&&x| x == 0).count();
            out.push(0x80 | u8::try_from(b.len() - skip).unwrap_or(0));
            out.extend_from_slice(&b[skip..]);
        }
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        len(&mut out, body.len());
        out.extend_from_slice(body);
        out
    }

    fn seq(parts: &[&[u8]]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }

    // 1.2.840.10045.4.3.2 ecdsa-with-SHA256
    const ECDSA_SHA256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    // 1.2.840.10045.2.1 id-ecPublicKey, 1.2.840.10045.3.1.7 prime256v1
    const EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    // 2.5.4.3 commonName, 2.5.29.17 subjectAltName
    const CN: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
    const SAN: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];

    /// Days since 1970-01-01 to (year, month, day) (H. Hinnant's civil_from_days).
    fn civil(days: i64) -> (i64, u32, u32) {
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
        let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
        let y = yoe + era * 400 + i64::from(m <= 2);
        (y, m, d)
    }

    /// RFC 5280 §4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050.
    pub(super) fn time(unix_s: u64) -> Vec<u8> {
        let secs = i64::try_from(unix_s).unwrap_or(i64::MAX);
        let (y, mo, d) = civil(secs.div_euclid(86_400));
        let tod = secs.rem_euclid(86_400);
        let (h, mi, s) = (tod / 3_600, (tod % 3_600) / 60, tod % 60);
        if (1950..2050).contains(&y) {
            tlv(
                0x17,
                format!("{:02}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z", y % 100).as_bytes(),
            )
        } else {
            tlv(
                0x18,
                format!("{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z").as_bytes(),
            )
        }
    }

    pub(super) fn tbs(
        serial: &[u8],
        not_before: u64,
        not_after: u64,
        point: &[u8],
        dns: &str,
    ) -> Vec<u8> {
        let version = tlv(0xa0, &tlv(0x02, &[2]));
        let alg = seq(&[ECDSA_SHA256]);
        let name = seq(&[&tlv(
            0x31,
            &seq(&[CN, &tlv(0x0c, b"nv-stx cp-020 racks fast")]),
        )]);
        let validity = seq(&[&time(not_before), &time(not_after)]);
        let mut bits = vec![0u8];
        bits.extend_from_slice(point);
        let spki = seq(&[&seq(&[EC_PUBLIC_KEY, P256]), &tlv(0x03, &bits)]);
        let san = seq(&[SAN, &tlv(0x04, &seq(&[&tlv(0x82, dns.as_bytes())]))]);
        let exts = tlv(0xa3, &seq(&[&san]));
        seq(&[
            &version,
            &tlv(0x02, serial),
            &alg,
            &name,
            &validity,
            &name,
            &spki,
            &exts,
        ])
    }

    pub(super) fn certificate(tbs: &[u8], sig: &[u8]) -> Vec<u8> {
        let mut bits = vec![0u8];
        bits.extend_from_slice(sig);
        seq(&[tbs, &seq(&[ECDSA_SHA256]), &tlv(0x03, &bits)])
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn times_use_the_rfc_5280_forms() {
            assert_eq!(super::time(0), b"\x17\x0d700101000000Z");
            // 2026-11-15T09:30:00Z
            assert_eq!(super::time(1_794_735_000), b"\x17\x0d261115093000Z");
            // 2050-01-01T00:00:00Z is GeneralizedTime
            assert_eq!(super::time(2_524_608_000), b"\x18\x0f20500101000000Z");
        }
    }
}

#[cfg(test)]
mod tests;
