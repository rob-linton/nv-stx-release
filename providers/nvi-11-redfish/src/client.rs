//! The Redfish client: GET only, a closed allowlist of six documents ([`Document`]) plus the member documents of two of
//! its collections ([`MemberPath`]), one configured BMC, bounded in size and time.
//!
//! No code path can send another method, host or path: the paths are constants of [`Document`] or a [`MemberPath`],
//! the host is the configured IP literal, and [`RedfishClient::request`] (the only entry point taking a method and a
//! path as text) refuses any method but [`METHOD`] and any path that is not exactly one of the six, before any byte is
//! sent. The request is HTTP/1.1 with `Connection: close` and `Accept-Encoding: identity`.
//!
//! The one widening (S4.28 R2b, review M1, XO ruling (b)): a DMTF-conformant collection lists each member only by its
//! `@odata.id`, so a version lives in the member's own document. [`MemberPath::new`] admits exactly
//! `<collection path>/<id>` for the [`Collection`]s `Managers` and `FirmwareInventory`, `<id>` one path segment that
//! [`member_segment`] accepts (unreserved characters or `%HH` escapes of safe bytes; no `/`, `..`, query or
//! fragment); every other text is refused before anything is sent. [`RedfishClient::get_member`] takes only a
//! [`MemberPath`] and reads it through the same connection path as a document: same pin, grant, credential, bounds and
//! status rule.
//!
//! Every status but `200` ends the request as [`FetchError::Status`] with the code alone: a redirect is never
//! followed, and the answer's body is never parsed, logged or kept (this BMC echoes a rejected password in its error
//! body: evidence `bf3-bmc-readonly-20261112`). A `200`'s body is read by `Content-Length`, by chunked framing, or to
//! a clean TLS close, within [`Bounds::max_response`] and the request deadline.
//!
//! The service root is read without credentials (it answers unauthenticated: same evidence); the other five carry the
//! basic-authentication header from the referenced credential.
//!
//! Every connection goes through `nv_stx_net::egress::connect` under the client's one E-16 grant (S4.28 R2; SEAM-12
//! §3.5): owner `Provider("nvi-11-bmc")`, the configured address as a literal `Addr` (never a name, never a
//! network), redirects `Deny`. A target other than that address is refused before any socket is opened, and the
//! production policy judges the address (loopback, link-local and other non-unicast space are never dialled).

use std::fmt;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_net::egress::{
    self, Destination, EgressGrant, EgressOwner, EgressPolicy, EgressPurpose, ProductionPolicy,
    Resolve, ServerIdentity, Target,
};
use nv_stx_net::error::NetError;
use nv_stx_net::plane::NetworkPlane;
use nv_stx_platform::status::{INVENTORY_FIRMWARE_MAX, INVENTORY_MANAGER_FIRMWARE_MAX};
use nv_stx_types::generation::ConfigGeneration;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use zeroize::Zeroizing;

use crate::INTEGRATION;
use crate::config::{BaseUrl, CertPin};
use crate::credential::Credential;
use crate::tls::{TlsConfigError, client_config};

/// The one method the client sends.
pub const METHOD: &str = "GET";

/// The largest answer read, head and body together.
pub const MAX_RESPONSE: usize = 512 * 1024;
/// The largest answer head.
pub const MAX_HEAD: usize = 16 * 1024;
/// The connect deadline: the egress module's (S4.28 R2: every dial goes through `nv_stx_net::egress::connect`), at
/// most [`REQUEST_DEADLINE`].
pub const CONNECT_TIMEOUT: Duration = egress::CONNECT_TIMEOUT;
/// The deadline of one request, connect and handshake included.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// The deadline of one poll (every request of it).
pub const POLL_DEADLINE: Duration = Duration::from_secs(30);
/// The most requests one poll sends: one per [`Document`], plus at most [`Collection::max_members`] member documents of
/// each [`Collection`] (6 + 4 + 32 = 42).
pub const MAX_REQUESTS_PER_POLL: usize =
    Document::ALL.len() + INVENTORY_MANAGER_FIRMWARE_MAX + INVENTORY_FIRMWARE_MAX;
/// The longest member ID ([`member_segment`]), escapes included: the inventory's kept-text bound.
pub const MEMBER_ID_MAX: usize = 64;

/// The allowlisted documents, in poll order. Closed: there is no way to name another path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Document {
    /// `/redfish/v1/`, the service root (read without credentials).
    ServiceRoot,
    /// `/redfish/v1/Systems/Bluefield`.
    System,
    /// `/redfish/v1/Managers`.
    Managers,
    /// `/redfish/v1/Chassis`.
    Chassis,
    /// `/redfish/v1/UpdateService/FirmwareInventory`.
    FirmwareInventory,
    /// `/redfish/v1/TaskService/Tasks`.
    Tasks,
}

impl Document {
    /// Every document, in poll order.
    pub const ALL: [Self; 6] = [
        Self::ServiceRoot,
        Self::System,
        Self::Managers,
        Self::Chassis,
        Self::FirmwareInventory,
        Self::Tasks,
    ];

    /// The request path.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::ServiceRoot => "/redfish/v1/",
            Self::System => "/redfish/v1/Systems/Bluefield",
            Self::Managers => "/redfish/v1/Managers",
            Self::Chassis => "/redfish/v1/Chassis",
            Self::FirmwareInventory => "/redfish/v1/UpdateService/FirmwareInventory",
            Self::Tasks => "/redfish/v1/TaskService/Tasks",
        }
    }

    /// The short label reports and logs use.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ServiceRoot => "service_root",
            Self::System => "system",
            Self::Managers => "managers",
            Self::Chassis => "chassis",
            Self::FirmwareInventory => "firmware_inventory",
            Self::Tasks => "tasks",
        }
    }

    /// The document whose path is exactly `path`, if any (byte equality: no normalisation, no prefix match).
    #[must_use]
    pub fn from_path(path: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.path() == path)
    }

    /// Whether the request carries the credential: every document but the service root.
    #[must_use]
    pub const fn authenticated(self) -> bool {
        !matches!(self, Self::ServiceRoot)
    }
}

/// A collection whose member documents a poll may read (S4.28 R2b, review M1): the two that carry versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Collection {
    /// `/redfish/v1/Managers`: a member's `FirmwareVersion`.
    Managers,
    /// `/redfish/v1/UpdateService/FirmwareInventory`: a member's `Version`.
    FirmwareInventory,
}

impl Collection {
    /// The collection of `doc`, if its members may be read.
    #[must_use]
    pub const fn of(doc: Document) -> Option<Self> {
        match doc {
            Document::Managers => Some(Self::Managers),
            Document::FirmwareInventory => Some(Self::FirmwareInventory),
            _ => None,
        }
    }

    /// The collection document.
    #[must_use]
    pub const fn document(self) -> Document {
        match self {
            Self::Managers => Document::Managers,
            Self::FirmwareInventory => Document::FirmwareInventory,
        }
    }

    /// The most member documents one poll reads: the inventory summary's caps (`nv_stx_platform::status`), so no
    /// member is read that the report could not carry.
    #[must_use]
    pub const fn max_members(self) -> usize {
        match self {
            Self::Managers => INVENTORY_MANAGER_FIRMWARE_MAX,
            Self::FirmwareInventory => INVENTORY_FIRMWARE_MAX,
        }
    }
}

/// A byte a `%HH` escape in a member ID may stand for: printable ASCII except the path, query, fragment, escape and
/// dot characters (so an escape never spells `/`, `..`, `?`, `#` or a second escape).
const fn escape_ok(b: u8) -> bool {
    b.is_ascii_graphic() && !matches!(b, b'/' | b'\\' | b'.' | b'%' | b'?' | b'#')
}

/// The decoded form of a member ID `seg`, when `seg` is one bounded path segment (S4.28 R2b member rule): 1 to
/// [`MEMBER_ID_MAX`] bytes, each an RFC 3986 unreserved character (`A-Z a-z 0-9 - . _ ~`) or a `%HH` escape of a byte
/// [`escape_ok`] admits; never `.`, never containing `..`. A `/`, `?`, `#`, `\`, space, control or non-ASCII byte is
/// refused. `None` when refused.
#[must_use]
pub fn member_segment(seg: &str) -> Option<String> {
    let b = seg.as_bytes();
    if b.is_empty() || b.len() > MEMBER_ID_MAX || seg == "." || seg.contains("..") {
        return None;
    }
    let mut out = String::with_capacity(b.len());
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(c));
            i = i.saturating_add(1);
        } else if c == b'%' {
            let hex = b.get(i.saturating_add(1)..i.saturating_add(3))?;
            let v = u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
            if !hex.iter().all(u8::is_ascii_hexdigit) || !escape_ok(v) {
                return None;
            }
            out.push(char::from(v));
            i = i.saturating_add(3);
        } else {
            return None;
        }
    }
    Some(out)
}

/// A member document path admitted by the member rule: exactly `<the collection's path>/<id>`, `<id>` a
/// [`member_segment`]. Built only by [`MemberPath::new`], so a [`RedfishClient::get_member`] call can name nothing
/// else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberPath {
    collection: Collection,
    path: String,
}

impl MemberPath {
    /// The member path `odata_id` (a member's `@odata.id`, byte for byte) of `collection`.
    ///
    /// # Errors
    /// [`FetchError::Refused`]`(`[`Refusal::Path`]`)` unless `odata_id` is the collection's path, `/`, and one
    /// [`member_segment`]: another prefix, an absolute URL, a query, a fragment, a further `/`, a trailing `/` or a
    /// `..` is refused, and nothing is sent.
    pub fn new(collection: Collection, odata_id: &str) -> Result<Self, FetchError> {
        // SEAM-26 INV-NVP-35: the only widening of the allowlist is one bounded segment under these two collections
        let refused = FetchError::Refused(Refusal::Path);
        let seg = odata_id
            .strip_prefix(collection.document().path())
            .and_then(|r| r.strip_prefix('/'))
            .ok_or_else(|| refused.clone())?;
        member_segment(seg).ok_or(refused)?;
        Ok(Self {
            collection,
            path: odata_id.to_owned(),
        })
    }

    /// The collection.
    #[must_use]
    pub const fn collection(&self) -> Collection {
        self.collection
    }

    /// The request path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

/// Why [`RedfishClient::request`] refused before sending anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not [`METHOD`].
    Method,
    /// Not exactly one of the [`Document`] paths.
    Path,
    /// The egress grant or policy refused the dial (S4.28 R2): another address, or an address the policy never
    /// dials.
    Egress,
}

/// Which TLS step failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsFailure {
    /// The presented certificate does not match the pin (or does not parse).
    Certificate,
    /// Any other TLS failure.
    Handshake,
}

/// Why one request failed. Its [`fmt::Display`] is the reason reports and logs carry: short, and never a body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// Refused before sending.
    Refused(Refusal),
    /// The connect failed.
    Connect(ErrorKind),
    /// TLS failed.
    Tls(TlsFailure),
    /// The request could not be written.
    Write(ErrorKind),
    /// A read failed.
    Read(ErrorKind),
    /// The deadline passed.
    Timeout,
    /// The answer was larger than the bound.
    TooLarge,
    /// The status was not 200 (a redirect included: it is never followed). The body is not read.
    Status(u16),
    /// The answer was not the expected HTTP or document shape.
    Malformed(&'static str),
    /// The poll's request budget was spent.
    Budget,
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(Refusal::Method) => f.write_str("refused: method"),
            Self::Refused(Refusal::Path) => f.write_str("refused: path"),
            Self::Refused(Refusal::Egress) => f.write_str("refused: egress"),
            Self::Connect(k) => write!(f, "connect: {k}"),
            Self::Tls(TlsFailure::Certificate) => f.write_str("tls: certificate_not_pinned"),
            Self::Tls(TlsFailure::Handshake) => f.write_str("tls: handshake"),
            Self::Write(k) => write!(f, "write: {k}"),
            Self::Read(k) => write!(f, "read: {k}"),
            Self::Timeout => f.write_str("timeout"),
            Self::TooLarge => f.write_str("response_too_large"),
            Self::Status(s) => write!(f, "http_status: {s}"),
            Self::Malformed(w) => write!(f, "malformed: {w}"),
            Self::Budget => f.write_str("request_budget_spent"),
        }
    }
}

impl std::error::Error for FetchError {}

/// The client's bounds. [`RedfishClient::with_bounds`] only tightens them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// The largest answer, head and body.
    pub max_response: usize,
    /// One request's deadline.
    pub request_deadline: Duration,
    /// One poll's deadline.
    pub poll_deadline: Duration,
    /// The most requests one poll sends.
    pub max_requests: usize,
}

impl Bounds {
    /// The production bounds.
    pub const DEFAULT: Self = Self {
        max_response: MAX_RESPONSE,
        request_deadline: REQUEST_DEADLINE,
        poll_deadline: POLL_DEADLINE,
        max_requests: MAX_REQUESTS_PER_POLL,
    };
}

/// The client's one E-16 egress grant for `base` (S4.28 R2; SEAM-12 §3.5 E-16, "admitted NVIDIA adapters" to a
/// Redfish endpoint on the `Platform` plane): exactly that address and port as a literal `Addr`, the server identity
/// that same IP (the certificate is checked by its pin, [`crate::tls`]), redirects `Deny`, one connection, never
/// expiring while the process runs; enabled by the first configuration generation (the unit's environment).
#[must_use]
pub fn bmc_grant(base: BaseUrl) -> EgressGrant {
    // SEAM-12 INV-NET-28: one grant, one literal destination, no wildcard, no name, no network
    EgressGrant::new(
        None,
        EgressOwner::Provider(INTEGRATION),
        EgressPurpose::E16,
        NetworkPlane::Platform,
        Destination::Addr(SocketAddr::new(base.ip, base.port)),
        ServerIdentity {
            dns_name: base.ip.to_string(),
            trust_anchor: "pin:sha256".to_owned(),
        },
        ConfigGeneration::FIRST,
    )
}

/// The client never resolves a name: its grant is a literal address, so `connect` never asks.
struct NoResolver;

impl Resolve for NoResolver {
    fn resolve(&self, _name: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Err(std::io::Error::from(ErrorKind::Unsupported))
    }
}

/// The Redfish client for one BMC (module doc).
pub struct RedfishClient {
    base: BaseUrl,
    grant: EgressGrant,
    policy: Arc<dyn EgressPolicy>,
    tls: Arc<ClientConfig>,
    credential: Credential,
    bounds: Bounds,
}

impl fmt::Debug for RedfishClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedfishClient")
            .field("base", &self.base)
            .field("grant", &self.grant.log_id())
            .field("credential", &self.credential)
            .field("bounds", &self.bounds)
            .finish_non_exhaustive()
    }
}

impl RedfishClient {
    /// A client for `base`, trusting only `pin`, authenticating with `credential`, dialling only under
    /// [`bmc_grant`]`(base)` as the production egress policy judges it.
    ///
    /// # Errors
    /// [`TlsConfigError`].
    pub fn new(
        base: BaseUrl,
        pin: CertPin,
        credential: Credential,
    ) -> Result<Self, TlsConfigError> {
        Ok(Self {
            base,
            grant: bmc_grant(base),
            policy: Arc::new(ProductionPolicy),
            tls: client_config(pin)?,
            credential,
            bounds: Bounds::DEFAULT,
        })
    }

    /// This client judged by `policy` instead of the production policy. The grant does not change: a policy only
    /// admits or refuses the grant's one address. The process entry point never calls this; a test's in-process BMC
    /// on loopback does.
    #[must_use]
    pub fn with_egress_policy(mut self, policy: Arc<dyn EgressPolicy>) -> Self {
        self.policy = policy;
        self
    }

    /// The one egress grant every dial uses.
    #[must_use]
    pub const fn egress_grant(&self) -> &EgressGrant {
        &self.grant
    }

    /// This client with tighter bounds (each never looser than [`Bounds::DEFAULT`]).
    #[must_use]
    pub fn with_bounds(mut self, b: Bounds) -> Self {
        self.bounds = Bounds {
            max_response: b.max_response.min(MAX_RESPONSE),
            request_deadline: b.request_deadline.min(REQUEST_DEADLINE),
            poll_deadline: b.poll_deadline.min(POLL_DEADLINE),
            max_requests: b.max_requests.min(MAX_REQUESTS_PER_POLL),
        };
        self
    }

    /// The bounds in force.
    #[must_use]
    pub const fn bounds(&self) -> Bounds {
        self.bounds
    }

    /// One request by method and path text: refused unless `method` is [`METHOD`] and `path` is exactly one of the
    /// [`Document`] paths, before anything is sent; then [`RedfishClient::get`].
    ///
    /// # Errors
    /// [`FetchError::Refused`], else as [`RedfishClient::get`].
    pub fn request(&self, method: &str, path: &str) -> Result<Vec<u8>, FetchError> {
        // SEAM-26 INV-NVP-35: a read-only adapter has no request but GET; there is no vendor-command path
        if method != METHOD {
            return Err(FetchError::Refused(Refusal::Method));
        }
        // SEAM-26 INV-NVP-35: only the allowlisted documents; no passthrough of a caller's path
        let doc = Document::from_path(path).ok_or(FetchError::Refused(Refusal::Path))?;
        self.get(doc, Instant::now() + self.bounds.request_deadline)
    }

    /// The request head for `path` (a [`Document`] constant or a [`MemberPath`]): built from that path, the configured
    /// address and (when `authenticated`) the credential, in a buffer wiped on drop.
    fn request_head(&self, path: &str, authenticated: bool) -> Zeroizing<Vec<u8>> {
        let host = match self.base.ip {
            std::net::IpAddr::V4(a) => format!("{a}:{}", self.base.port),
            std::net::IpAddr::V6(a) => format!("[{a}]:{}", self.base.port),
        };
        let mut h = Zeroizing::new(Vec::with_capacity(512));
        h.extend_from_slice(
            format!(
                "{METHOD} {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nOData-Version: 4.0\r\nConnection: close\r\n",
            )
            .as_bytes(),
        );
        if authenticated {
            h.extend_from_slice(b"Authorization: ");
            h.extend_from_slice(self.credential.header_value().as_bytes());
            h.extend_from_slice(b"\r\n");
        }
        h.extend_from_slice(b"\r\n");
        h
    }

    /// One GET of `doc`, finished by `deadline` (and by the request deadline, whichever is first): the body of a `200`.
    ///
    /// # Errors
    /// [`FetchError`]; a non-200 is [`FetchError::Status`] and its body is dropped unread.
    pub fn get(&self, doc: Document, deadline: Instant) -> Result<Vec<u8>, FetchError> {
        self.fetch(doc.path(), doc.authenticated(), deadline)
    }

    /// One GET of the member document `member` (always with the credential), as [`RedfishClient::get`]: same pin,
    /// grant, bounds and status rule.
    ///
    /// # Errors
    /// [`FetchError`]; a non-200 is [`FetchError::Status`] and its body is dropped unread.
    pub fn get_member(
        &self,
        member: &MemberPath,
        deadline: Instant,
    ) -> Result<Vec<u8>, FetchError> {
        self.fetch(member.path(), true, deadline)
    }

    /// One GET of `path`, which is a [`Document`] constant or a [`MemberPath`]'s (the two callers above).
    fn fetch(
        &self,
        path: &str,
        authenticated: bool,
        deadline: Instant,
    ) -> Result<Vec<u8>, FetchError> {
        let deadline = deadline.min(Instant::now() + self.bounds.request_deadline);
        let left = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(FetchError::Timeout)
        };
        let addr = SocketAddr::new(self.base.ip, self.base.port);
        left()?;
        // SEAM-26 INV-NVP-35: every request's path is logged before it is sent, so the journal shows the allowlist was
        // kept; the path is an allowlisted constant or a checked MemberPath, never the credential, a header or a body
        tracing::info!(path, authenticated, "nvi-11-bmc: GET");
        // the grant never expires (`expires_at` is `None`), so no wall clock is read for it (SEAM-06: none is trusted)
        debug_assert!(self.grant.expires_at.is_none());
        // SEAM-12 INV-NET-28: the dial goes through the grant and the policy; nothing else opens a socket here
        let (sock, _permit) = egress::connect(
            &self.grant,
            &Target::Addr(addr),
            &*self.policy,
            &NoResolver,
            0,
        )
        .map_err(|e| match e {
            NetError::EgressDenied { .. } => FetchError::Refused(Refusal::Egress),
            _ => FetchError::Connect(ErrorKind::ConnectionRefused),
        })?;
        let server_name = self
            .grant
            .server_identity
            .server_name_for(&self.grant.destination)
            .map_err(|_| FetchError::Refused(Refusal::Egress))?;
        let conn = ClientConnection::new(Arc::clone(&self.tls), server_name)
            .map_err(|_| FetchError::Tls(TlsFailure::Handshake))?;
        let mut tls = StreamOwned::new(conn, sock);
        tls.sock
            .set_write_timeout(Some(left()?))
            .map_err(|e| FetchError::Write(e.kind()))?;
        tls.sock
            .set_read_timeout(Some(left()?))
            .map_err(|e| FetchError::Read(e.kind()))?;
        // the handshake runs here; a certificate that does not match the pin fails it before the head is sent
        let head = self.request_head(path, authenticated);
        tls.write_all(&head)
            .and_then(|()| tls.flush())
            .map_err(|e| io_error(&e, FetchError::Write))?;
        drop(head);
        let mut reader = Response::new(self.bounds.max_response);
        let mut chunk = [0u8; 16 * 1024];
        loop {
            if let Some(body) = reader.complete()? {
                return Ok(body);
            }
            tls.sock
                .set_read_timeout(Some(left()?))
                .map_err(|e| FetchError::Read(e.kind()))?;
            match tls.read(&mut chunk) {
                Ok(0) => return reader.eof(),
                Ok(n) => reader.push(chunk.get(..n).unwrap_or_default())?,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(io_error(&e, FetchError::Read)),
            }
        }
    }
}

/// An I/O error of the TLS stream: a rustls error inside is a TLS failure (a certificate one when the pin refused),
/// a timeout is [`FetchError::Timeout`], anything else is `phase(kind)`.
fn io_error(e: &std::io::Error, phase: fn(ErrorKind) -> FetchError) -> FetchError {
    if let Some(r) = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
        return match r {
            rustls::Error::InvalidCertificate(_) => FetchError::Tls(TlsFailure::Certificate),
            _ => FetchError::Tls(TlsFailure::Handshake),
        };
    }
    match e.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => FetchError::Timeout,
        k => phase(k),
    }
}

/// How a `200`'s body ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    Length(usize),
    Chunked,
    Close,
}

/// The incremental answer reader: the head first (status before any header is trusted), then the body by its framing.
struct Response {
    buf: Vec<u8>,
    max: usize,
    /// The body's start and framing, once the head is read and its status is 200.
    body: Option<(usize, Framing)>,
}

impl Response {
    fn new(max: usize) -> Self {
        Self {
            buf: Vec::with_capacity(16 * 1024),
            max,
            body: None,
        }
    }

    fn push(&mut self, bytes: &[u8]) -> Result<(), FetchError> {
        if self.buf.len().saturating_add(bytes.len()) > self.max {
            return Err(FetchError::TooLarge);
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// The body when complete; `None` while more bytes are needed.
    fn complete(&mut self) -> Result<Option<Vec<u8>>, FetchError> {
        if self.body.is_none() {
            let Some(end) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                if self.buf.len() > MAX_HEAD {
                    return Err(FetchError::Malformed("head"));
                }
                return Ok(None);
            };
            if end > MAX_HEAD {
                return Err(FetchError::Malformed("head"));
            }
            let framing = parse_head(self.buf.get(..end).unwrap_or_default(), self.max)?;
            self.body = Some((end.saturating_add(4), framing));
        }
        let Some((start, framing)) = self.body else {
            return Ok(None);
        };
        let body = self.buf.get(start..).unwrap_or_default();
        match framing {
            Framing::Length(n) => match body.len().cmp(&n) {
                std::cmp::Ordering::Less => Ok(None),
                std::cmp::Ordering::Equal => Ok(Some(body.to_vec())),
                std::cmp::Ordering::Greater => Err(FetchError::Malformed("body_past_length")),
            },
            Framing::Chunked => decode_chunked(body),
            Framing::Close => Ok(None),
        }
    }

    /// A clean close: the end of a close-delimited body; for any other framing (or no head yet) a truncation.
    fn eof(&mut self) -> Result<Vec<u8>, FetchError> {
        match self.body {
            Some((start, Framing::Close)) => Ok(self.buf.get(start..).unwrap_or_default().to_vec()),
            _ => Err(FetchError::Malformed("truncated")),
        }
    }
}

/// The head of an answer: the status (anything but 200 ends the request, unread), then the framing headers.
fn parse_head(head: &[u8], max: usize) -> Result<Framing, FetchError> {
    let head = std::str::from_utf8(head).map_err(|_| FetchError::Malformed("head"))?;
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or_default();
    let mut parts = status.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(FetchError::Malformed("status_line"));
    }
    let code: u16 = parts
        .next()
        .filter(|c| c.len() == 3 && c.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|c| c.parse().ok())
        .ok_or(FetchError::Malformed("status_line"))?;
    // a redirect is a status like any other: never followed; no header of a non-200 is read
    if code != 200 {
        return Err(FetchError::Status(code));
    }
    let mut length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or(FetchError::Malformed("header"))?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") || chunked {
                return Err(FetchError::Malformed("transfer_encoding"));
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-encoding") {
            if !value.eq_ignore_ascii_case("identity") {
                return Err(FetchError::Malformed("content_encoding"));
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            let n = value
                .parse::<usize>()
                .map_err(|_| FetchError::Malformed("content_length"))?;
            if length.is_some_and(|l| l != n) {
                return Err(FetchError::Malformed("content_length"));
            }
            length = Some(n);
        }
    }
    match (chunked, length) {
        (true, Some(_)) => Err(FetchError::Malformed("transfer_encoding")),
        (true, None) => Ok(Framing::Chunked),
        (false, Some(n)) if n > max => Err(FetchError::TooLarge),
        (false, Some(n)) => Ok(Framing::Length(n)),
        (false, None) => Ok(Framing::Close),
    }
}

/// Decodes a chunked body (RFC 9112 §7.1): `Some(body)` once the last chunk and the trailer section are read, `None`
/// while incomplete. Chunk extensions are ignored; trailers are skipped, never interpreted.
fn decode_chunked(mut data: &[u8]) -> Result<Option<Vec<u8>>, FetchError> {
    let crlf = |d: &[u8]| d.windows(2).position(|w| w == b"\r\n");
    let mut out = Vec::new();
    loop {
        let Some(eol) = crlf(data) else {
            return Ok(None);
        };
        let line = data.get(..eol).unwrap_or_default();
        let size_text = line.split(|b| *b == b';').next().unwrap_or_default();
        let size_text = std::str::from_utf8(size_text)
            .map_err(|_| FetchError::Malformed("chunk_size"))?
            .trim();
        if size_text.is_empty() || size_text.len() > 8 {
            return Err(FetchError::Malformed("chunk_size"));
        }
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| FetchError::Malformed("chunk_size"))?;
        data = data.get(eol.saturating_add(2)..).unwrap_or_default();
        if size == 0 {
            // the trailer section: lines until an empty one
            loop {
                let Some(eol) = crlf(data) else {
                    return Ok(None);
                };
                if eol == 0 {
                    return Ok(Some(out));
                }
                data = data.get(eol.saturating_add(2)..).unwrap_or_default();
            }
        }
        let Some(chunk) = data.get(..size) else {
            return Ok(None);
        };
        match data.get(size..size.saturating_add(2)) {
            None => return Ok(None),
            Some(b"\r\n") => {}
            Some(_) => return Err(FetchError::Malformed("chunk_end")),
        }
        out.extend_from_slice(chunk);
        data = data.get(size.saturating_add(2)..).unwrap_or_default();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn allowlist_is_exact() {
        for d in Document::ALL {
            assert_eq!(Document::from_path(d.path()), Some(d));
        }
        // byte equality only: no normalisation, no prefix, no case folding
        for p in [
            "/redfish/v1",
            "/redfish/v1/Systems/Bluefield/",
            "/redfish/v1/Systems/Bluefield/Actions/ComputerSystem.Reset",
            "/redfish/v1/Managers/../AccountService/Accounts",
            "/redfish/v1/managers",
            "/redfish/v1/Chassis?$expand=*",
            "/redfish/v1/UpdateService",
            "http://192.0.2.1/redfish/v1/",
            "",
        ] {
            assert_eq!(Document::from_path(p), None, "{p}");
        }
        assert!(!Document::ServiceRoot.authenticated());
        assert!(Document::ALL.iter().skip(1).all(|d| d.authenticated()));
    }

    #[test]
    fn member_rule_is_one_bounded_segment_under_the_collection() {
        let fw = Collection::FirmwareInventory;
        for ok in [
            "/redfish/v1/UpdateService/FirmwareInventory/BMC_Firmware",
            "/redfish/v1/UpdateService/FirmwareInventory/Bluefield_FW_ERoT",
            "/redfish/v1/UpdateService/FirmwareInventory/fw-1.2~a",
            "/redfish/v1/UpdateService/FirmwareInventory/a%2Bb",
        ] {
            assert_eq!(MemberPath::new(fw, ok).unwrap().path(), ok);
        }
        assert!(
            MemberPath::new(Collection::Managers, "/redfish/v1/Managers/Bluefield_BMC").is_ok()
        );
        let long = format!(
            "/redfish/v1/UpdateService/FirmwareInventory/{}",
            "x".repeat(MEMBER_ID_MAX + 1)
        );
        for bad in [
            "/redfish/v1/Systems/x",
            "/redfish/v1/UpdateService/FirmwareInventory",
            "/redfish/v1/UpdateService/FirmwareInventory/",
            "/redfish/v1/UpdateService/FirmwareInventory/../../AccountService",
            "/redfish/v1/UpdateService/FirmwareInventory/..",
            "/redfish/v1/UpdateService/FirmwareInventory/.",
            "/redfish/v1/UpdateService/FirmwareInventory/a..b",
            "/redfish/v1/UpdateService/FirmwareInventory/%2E%2E",
            "/redfish/v1/UpdateService/FirmwareInventory/a%2Fb",
            "/redfish/v1/UpdateService/FirmwareInventory/a%2fb",
            "/redfish/v1/UpdateService/FirmwareInventory/a%3Fb",
            "/redfish/v1/UpdateService/FirmwareInventory/a%25",
            "/redfish/v1/UpdateService/FirmwareInventory/a%0Ab",
            "/redfish/v1/UpdateService/FirmwareInventory/a%20b",
            "/redfish/v1/UpdateService/FirmwareInventory/a%+1",
            "/redfish/v1/UpdateService/FirmwareInventory/a%",
            "/redfish/v1/UpdateService/FirmwareInventory/BMC?$expand=*",
            "/redfish/v1/UpdateService/FirmwareInventory/BMC#x",
            "/redfish/v1/UpdateService/FirmwareInventory/BMC/Settings",
            "/redfish/v1/UpdateService/FirmwareInventory/BMC/",
            "/redfish/v1/UpdateService/FirmwareInventory/a b",
            "/redfish/v1/UpdateService/FirmwareInventory/a\r\nX: y",
            "/redfish/v1/UpdateService/FirmwareInventoryX/BMC",
            "/redfish/v1/UpdateService/FirmwareInventory//BMC",
            "https://other/redfish/v1/UpdateService/FirmwareInventory/BMC",
            "/redfish/v1/Managers/Bluefield_BMC",
            long.as_str(),
        ] {
            assert_eq!(
                MemberPath::new(fw, bad),
                Err(FetchError::Refused(Refusal::Path)),
                "{bad}"
            );
        }
        // the six base paths are unchanged: a member path is still not a document
        assert_eq!(
            Document::from_path("/redfish/v1/Managers/Bluefield_BMC"),
            None
        );
        assert_eq!(MAX_REQUESTS_PER_POLL, 6 + 4 + 32);
    }

    #[test]
    fn head_status_first_and_framing() {
        assert_eq!(
            parse_head(
                b"HTTP/1.1 301 Moved\r\nLocation: /redfish/v1/AccountService",
                100
            ),
            Err(FetchError::Status(301))
        );
        assert_eq!(
            parse_head(b"HTTP/1.1 200 OK\r\nContent-Length: 5", 100),
            Ok(Framing::Length(5))
        );
        assert_eq!(
            parse_head(b"HTTP/1.1 200 OK\r\nContent-Length: 500", 100),
            Err(FetchError::TooLarge)
        );
        assert_eq!(
            parse_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked", 100),
            Ok(Framing::Chunked)
        );
        assert_eq!(
            parse_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked", 100),
            Err(FetchError::Malformed("transfer_encoding"))
        );
        assert_eq!(
            parse_head(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip", 100),
            Err(FetchError::Malformed("content_encoding"))
        );
        assert_eq!(
            parse_head(b"HTTP/1.1 200 OK\r\nServer: x", 100),
            Ok(Framing::Close)
        );
    }

    #[test]
    fn chunked_decoding() {
        assert_eq!(
            decode_chunked(b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n"),
            Ok(Some(b"Wikipedia".to_vec()))
        );
        assert_eq!(
            decode_chunked(b"4\r\nWiki\r\n0\r\nX-T: 1\r\n\r\n"),
            Ok(Some(b"Wiki".to_vec()))
        );
        assert_eq!(decode_chunked(b"4\r\nWi"), Ok(None));
        assert_eq!(decode_chunked(b"4\r\nWiki\r\n0\r\n"), Ok(None));
        assert_eq!(
            decode_chunked(b"4\r\nWikiXX"),
            Err(FetchError::Malformed("chunk_end"))
        );
        assert_eq!(
            decode_chunked(b"zz\r\n"),
            Err(FetchError::Malformed("chunk_size"))
        );
    }
}
