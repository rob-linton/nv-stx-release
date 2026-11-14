//! [`WebhookEgress`]: the `https-webhook-v1` profile of broker egress (feature `webhook-egress`; see [`super`]).

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_extension_api::errors::ExtError;
use nv_stx_net::egress::{
    self, Destination, EgressGrant, EgressOwner, EgressPolicy, EgressPurpose, Resolve,
    ServerIdentity, Target,
};
use nv_stx_net::error::NetError;
use nv_stx_net::plane::NetworkPlane;
use nv_stx_types::generation::ConfigGeneration;
use nv_stx_types::id::{BindingId, NamespaceId};
use zeroize::Zeroizing;

use super::{Egress, MAX_BODY, PROFILE_HTTPS_WEBHOOK_V1, name_ok};
use crate::broker::webhook::{self, HEADER_ID, HEADER_SIGNATURE, HEADER_TIMESTAMP};

/// The trust-anchor set a webhook destination's certificate is verified against: the operator's, given to
/// [`EgressNet::tls`], never the OS store (SEAM-01 INV-WS-53).
pub const TRUST_ANCHOR: &str = "webhook-destinations";
/// The longest destination URL.
pub const MAX_URL: usize = 2048;
/// The most destinations one set holds.
pub const MAX_DESTINATIONS: usize = 64;
/// The most bytes read for an answer's status line and headers; the body is not read.
pub const MAX_RESPONSE_HEAD: usize = 16 * 1024;
/// The read and write timeout of one exchange.
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Why a destination, or a set of them, was refused. Carries no key bytes and no URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationError {
    /// A name outside `[a-z0-9][a-z0-9._-]{0,63}`.
    Name,
    /// A URL that is not `https://<host>[:<port>][/<path>]` within [`MAX_URL`] bytes of printable ASCII, with no
    /// userinfo, query or fragment.
    Url,
    /// A signing key outside the signer's 24-64 bytes.
    Key,
    /// A name given twice in one set.
    Duplicate,
    /// More than [`MAX_DESTINATIONS`].
    TooMany,
    /// Trust anchors that hold no certificate, or one that is not a usable anchor.
    Anchors,
}

impl std::fmt::Display for DestinationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Name => "a destination name is not [a-z0-9][a-z0-9._-]{0,63}",
            Self::Url => "a destination URL is not https://<host>[:<port>][/<path>]",
            Self::Key => "a destination's signing key is not 24 to 64 bytes",
            Self::Duplicate => "a destination name is given twice",
            Self::TooMany => "more than 64 destinations",
            Self::Anchors => "the trust anchors hold no usable PEM certificate",
        })
    }
}

impl std::error::Error for DestinationError {}

/// One configured destination: where the broker may POST for bindings of one namespace, and the key it signs with.
pub struct WebhookDestination {
    name: String,
    namespace: NamespaceId,
    destination: Destination,
    target: Target,
    /// The name (or IP literal) the server's certificate must cover.
    identity: String,
    /// The `Host` header.
    authority: String,
    /// The request target.
    path: String,
    key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for WebhookDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // the name only: an endpoint is class S3 (SEAM-18 §3.2) and the key is never shown
        f.debug_struct("WebhookDestination")
            .field("name", &self.name)
            .field("namespace", &self.namespace)
            .finish_non_exhaustive()
    }
}

impl WebhookDestination {
    /// The destination `name` of `namespace` at `url`, signed with `key`. The key is moved in and zeroed when the
    /// destination is dropped, or at once when it is refused.
    ///
    /// # Errors
    /// [`DestinationError::Name`], [`DestinationError::Url`] or [`DestinationError::Key`].
    pub fn new(
        name: &str,
        namespace: NamespaceId,
        url: &str,
        key: Vec<u8>,
    ) -> Result<Self, DestinationError> {
        let key = Zeroizing::new(key);
        if !name_ok(name) {
            return Err(DestinationError::Name);
        }
        if !(webhook::KEY_MIN..=webhook::KEY_MAX).contains(&key.len()) {
            return Err(DestinationError::Key);
        }
        let p = parse_url(url).ok_or(DestinationError::Url)?;
        Ok(Self {
            name: name.to_owned(),
            namespace,
            destination: p.destination,
            target: p.target,
            identity: p.identity,
            authority: p.authority,
            path: p.path,
            key,
        })
    }

    /// The destination's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The namespace whose bindings may use it.
    pub fn namespace(&self) -> NamespaceId {
        self.namespace
    }
}

/// The operator's destinations, at one configuration generation.
#[derive(Debug)]
pub struct WebhookDestinations {
    generation: ConfigGeneration,
    items: Vec<WebhookDestination>,
}

impl WebhookDestinations {
    /// The set `items` at `generation`.
    ///
    /// # Errors
    /// [`DestinationError::Duplicate`] or [`DestinationError::TooMany`].
    pub fn new(
        generation: ConfigGeneration,
        items: Vec<WebhookDestination>,
    ) -> Result<Self, DestinationError> {
        if items.len() > MAX_DESTINATIONS {
            return Err(DestinationError::TooMany);
        }
        for (i, d) in items.iter().enumerate() {
            if items[..i].iter().any(|e| e.name == d.name) {
                return Err(DestinationError::Duplicate);
            }
        }
        Ok(Self { generation, items })
    }

    /// The number of destinations.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// What [`WebhookEgress`] dials with: the production values, or a test's.
#[derive(Clone)]
pub struct EgressNet {
    /// Judges every resolved address (production: `nv_stx_net::egress::ProductionPolicy`).
    pub policy: Arc<dyn EgressPolicy>,
    /// Name resolution (production: `nv_stx_net::egress::SystemResolver`).
    pub resolver: Arc<dyn Resolve>,
    /// The `tls.external` client configuration over the operator's trust anchors (`nv_stx_net::tls::client_config`);
    /// `None` when there is no usable anchor, and then nothing is sent.
    pub tls: Option<Arc<rustls::ClientConfig>>,
    /// The wall clock, Unix seconds: the `webhook-timestamp` and the grant's expiry check.
    pub now_s: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// Read and write timeout of one exchange.
    pub io_timeout: Duration,
}

impl EgressNet {
    /// The production values over the operator's trust anchors `pem` (one or more PEM certificates): the production
    /// egress policy (SEAM-12: no loopback, link-local or metadata address; private space only when a destination names
    /// it literally), the system resolver, `tls.external` (TLS 1.3, no early data, no resumption, these anchors only,
    /// never the OS store) and the host clock.
    ///
    /// # Errors
    /// [`DestinationError::Anchors`] when `pem` holds no certificate, or one that is not a usable anchor.
    pub fn production_from_pem(pem: &[u8]) -> Result<Self, DestinationError> {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject;
        let anchors: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<_, _>>()
            .map_err(|_| DestinationError::Anchors)?;
        let tls =
            nv_stx_net::tls::client_config(nv_stx_net::tls::ClientTlsPolicy::External, &anchors)
                .map_err(|_| DestinationError::Anchors)?;
        Ok(Self {
            policy: Arc::new(egress::ProductionPolicy),
            resolver: Arc::new(egress::SystemResolver),
            tls: Some(Arc::new(tls)),
            now_s: Arc::new(wall_s),
            io_timeout: IO_TIMEOUT,
        })
    }
}

impl std::fmt::Debug for EgressNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressNet")
            .field("tls", &self.tls.is_some())
            .field("io_timeout", &self.io_timeout)
            .finish_non_exhaustive()
    }
}

/// The wall clock in Unix seconds. A `webhook-timestamp` describes the send for the receiver's replay window; it decides
/// nothing on the card (SEAM-06 trusted time not needed), and a clock before 1970 reads as 0.
pub fn wall_s() -> u64 {
    #[allow(clippy::disallowed_methods)]
    let now = std::time::SystemTime::now();
    now.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The `https-webhook-v1` egress of one binding: the destinations of its namespace only.
pub struct WebhookEgress {
    set: Arc<WebhookDestinations>,
    binding: BindingId,
    namespace: NamespaceId,
    net: EgressNet,
}

impl std::fmt::Debug for WebhookEgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookEgress")
            .field("binding", &self.binding)
            .field("namespace", &self.namespace)
            .field("destinations", &self.set.len())
            .finish_non_exhaustive()
    }
}

impl WebhookEgress {
    /// The egress of `binding` in `namespace` over `set`.
    pub fn new(
        set: Arc<WebhookDestinations>,
        binding: BindingId,
        namespace: NamespaceId,
        net: EgressNet,
    ) -> Self {
        Self {
            set,
            binding,
            namespace,
            net,
        }
    }

    /// The E-12 grant for `d`, owned by this binding: exactly its destination, redirects `Deny`, one connection.
    fn grant(&self, d: &WebhookDestination) -> EgressGrant {
        let mut g = EgressGrant::new(
            None,
            EgressOwner::Binding(self.binding),
            EgressPurpose::E12,
            NetworkPlane::External,
            d.destination.clone(),
            ServerIdentity {
                dns_name: d.identity.clone(),
                trust_anchor: TRUST_ANCHOR.to_owned(),
            },
            self.set.generation,
        );
        g.config_name = Some(d.name.clone());
        g
    }
}

impl Egress for WebhookEgress {
    fn request(
        &self,
        profile: &str,
        destination: &str,
        delivery_id: &str,
        body: &[u8],
        deadline: Instant,
    ) -> Result<u16, ExtError> {
        if profile != PROFILE_HTTPS_WEBHOOK_V1 {
            return Err(ExtError::CapabilityDenied);
        }
        // SEAM-16 INV-EXT-15: the namespace is the binding's, set by the host; a destination of another namespace is
        // refused exactly as an unknown one, so a worker learns nothing about other tenants' destinations
        let d = self
            .set
            .items
            .iter()
            .find(|d| d.name == destination && d.namespace == self.namespace)
            .ok_or(ExtError::CapabilityDenied)?;
        if body.len() > MAX_BODY {
            return Err(ExtError::WorkerResourceExceeded);
        }
        let now_s = (self.net.now_s)();
        // SEAM-16 INV-EXT-31: the broker signs with the destination's key; the worker never sees it
        let headers = webhook::sign(&[d.key.as_slice()], delivery_id, now_s, body)
            .map_err(|_| ExtError::WorkerResourceExceeded)?;
        let grant = self.grant(d);
        let fail = |reason: &str| {
            // the grant's identity and the reason only: never the URL, an address or the key (class S3)
            tracing::warn!(
                target: "nv_stx_extension::egress",
                grant = %grant.log_id(),
                binding = %self.binding,
                reason,
                "broker egress: no answer from the destination"
            );
            ExtError::DependencyUnavailable
        };
        // SEAM-12 INV-NET-28: the only dial is egress::connect under the grant, every resolved address judged first
        let tcp = match egress::connect_until(
            &grant,
            &d.target,
            self.net.policy.as_ref(),
            self.net.resolver.as_ref(),
            now_s.saturating_mul(1000),
            deadline,
        ) {
            Ok((tcp, _permit)) => tcp,
            Err(NetError::EgressDenied { reason }) => return Err(fail(reason.as_str())),
            Err(_) => return Err(fail("dial")),
        };
        // the handshake, the request and the answer share what is left before `deadline`: every socket read and write
        // re-arms its timeout to that (at most `io_timeout`), so a peer's pace cannot carry the call past it
        let tcp = Bounded {
            tcp,
            deadline,
            io: self.net.io_timeout,
        };
        let server_name = grant
            .server_identity
            .server_name_for(&grant.destination)
            .map_err(|_| fail("server_identity"))?;
        let tls = self
            .net
            .tls
            .as_ref()
            .ok_or_else(|| fail("no_trust_anchor"))?;
        let conn =
            rustls::ClientConnection::new(Arc::clone(tls), server_name).map_err(|_| fail("tls"))?;
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        let head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: nv-stx-broker\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n{HEADER_ID}: {}\r\n{HEADER_TIMESTAMP}: {}\r\n{HEADER_SIGNATURE}: {}\r\n\
             Connection: close\r\n\r\n",
            d.path,
            d.authority,
            body.len(),
            headers.id,
            headers.timestamp,
            headers.signature,
        );
        stream
            .write_all(head.as_bytes())
            .and_then(|()| stream.write_all(body))
            .and_then(|()| stream.flush())
            .map_err(|_| fail("send"))?;
        let status = read_status(&mut stream).ok_or_else(|| fail("answer"))?;
        stream.conn.send_close_notify();
        let _ = stream.flush();
        // SEAM-12 INV-NET-28: a redirect is never followed (also SEAM-16 §3.24); the 3xx is the answer
        tracing::info!(
            target: "nv_stx_extension::egress",
            grant = %grant.log_id(),
            binding = %self.binding,
            webhook_id = %headers.id,
            status,
            "broker egress: delivered to the destination"
        );
        Ok(status)
    }
}

/// A dialled connection whose every read and write waits at most what is left before `deadline`, and at most `io`;
/// past `deadline` each is `TimedOut` at once (S4.23 piece B, review M1 of piece A: the bound is on the whole exchange,
/// however rustls splits it into socket calls).
struct Bounded {
    tcp: std::net::TcpStream,
    deadline: Instant,
    io: Duration,
}

impl Bounded {
    fn wait(&self) -> std::io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        Ok(left.min(self.io))
    }
}

impl Read for Bounded {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let w = self.wait()?;
        self.tcp.set_read_timeout(Some(w))?;
        self.tcp.read(b)
    }
}

impl Write for Bounded {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let w = self.wait()?;
        self.tcp.set_write_timeout(Some(w))?;
        self.tcp.write(b)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// The status code of an HTTP/1.1 answer, from its head read within [`MAX_RESPONSE_HEAD`] bytes.
fn read_status(r: &mut impl Read) -> Option<u16> {
    let mut head = Vec::new();
    let mut b = [0u8; 512];
    while !head.windows(2).any(|w| w == b"\r\n") {
        if head.len() >= MAX_RESPONSE_HEAD {
            return None;
        }
        let n = r.read(&mut b).ok()?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(b.get(..n)?);
    }
    parse_status_line(&head)
}

/// `HTTP/1.x NNN …` → `NNN` (100-599).
fn parse_status_line(head: &[u8]) -> Option<u16> {
    let line = head.split(|&c| c == b'\n').next()?;
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))?;
    let code = rest.get(..3)?;
    if !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n = std::str::from_utf8(code).ok()?.parse::<u16>().ok()?;
    (100..=599).contains(&n).then_some(n)
}

/// A URL in the forms a grant and a request need.
struct Parsed {
    destination: Destination,
    target: Target,
    identity: String,
    authority: String,
    path: String,
}

/// Splits `https://<host>[:<port>][/<path>]`: printable ASCII without spaces, no userinfo (`@`), query (`?`) or
/// fragment (`#`). An IP literal is a literal `Addr` grant (the certificate must carry that IP), a name a `Host` grant.
fn parse_url(url: &str) -> Option<Parsed> {
    if url.len() > MAX_URL || !url.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    if rest.contains(['@', '?', '#', '\\']) {
        return None;
    }
    let (authority, path) = rest.find('/').map_or((rest, "/"), |i| rest.split_at(i));
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => 443,
            None => return None,
        };
        (h, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (authority, 443),
        }
    };
    if host.is_empty() || port == 0 {
        return None;
    }
    let (destination, target, identity) = match host.parse::<IpAddr>() {
        Ok(ip) => {
            let a = SocketAddr::new(ip, port);
            (Destination::Addr(a), Target::Addr(a), ip.to_string())
        }
        Err(_) if host.contains(':') => return None,
        Err(_) => (
            Destination::Host {
                name: host.to_ascii_lowercase(),
                port,
            },
            Target::Host {
                name: host.to_ascii_lowercase(),
                port,
            },
            host.to_ascii_lowercase(),
        ),
    };
    Some(Parsed {
        destination,
        target,
        identity,
        authority: authority.to_owned(),
        path: path.to_owned(),
    })
}

#[cfg(test)]
mod tests;
