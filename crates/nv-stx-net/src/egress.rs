//! Outbound connections (SEAM-12 §3.5): every dial goes through [`connect`] under an [`EgressGrant`], each resolved
//! address is judged by an [`EgressPolicy`] before any socket is opened, and redirects are `Deny` (WP-D3-29 task 2
//! slice 2; the SEAM-12 owner's conditions, nv-stx8, 8 November 2026). std only: resolution is a [`Resolve`] trait
//! whose production form is std `ToSocketAddrs`, and the stream is a std `TcpStream` the caller may hand to tokio.
//!
//! - [`ProductionPolicy`] always refuses loopback, link-local (169.254.0.0/16 with the metadata address, fe80::/10),
//!   multicast, unspecified, broadcast and the other non-unicast IPv4 blocks (0.0.0.0/8, 240.0.0.0/4). Private and ULA
//!   space (RFC 1918, 100.64.0.0/10, fc00::/7, the deprecated fec0::/10) is admitted only when the grant names it
//!   literally (`Addr` or `Cidr`), never when a `Host` name resolves there. Anything else must be public unicast.
//!   IPv4-mapped IPv6 and NAT64 (64:ff9b::/96) addresses are judged as their IPv4 address.
//! - [`connect`] refuses an expired grant, and a target that is not the grant's destination, before resolving; it
//!   dials only the addresses the policy authorized, each with [`CONNECT_TIMEOUT`].
//! - Loopback is reachable only through [`EgressGrant::loopback_for_test`], which exists in this crate's own test build
//!   only: no configuration of any service can reach it.
//! - Budgets ([`EgressBudget`]) are the caller's to enforce (a connection semaphore and a read throttle); this module
//!   opens one connection per call.
//! - [`connect_until`] bounds resolution by its deadline too ([`Resolve::resolve_within`]): [`SystemResolver`] runs
//!   the blocking lookup on its own thread and stops waiting at the deadline, with at most [`LOOKUP_CAP`] lookups
//!   outstanding; past the deadline or the cap the dial fails as a connect timeout does.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use nv_stx_types::CredentialRef;
use nv_stx_types::generation::ConfigGeneration;
use nv_stx_types::id::{BindingId, EgressGrantId};
use rustls::pki_types::ServerName;

use crate::error::{EgressDenial, NetError};
use crate::plane::NetworkPlane;

/// The connect deadline of one dial attempt (R7: connect 10 s).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Who holds a grant (§3.5 `EgressOwner`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EgressOwner {
    /// nv-stx-console (E-17, E-18).
    Console,
    /// A provider process, by its CP instance name (`Provider("cp-006")` for E-10; S4.22 S2b-2, nv-stx8's Q13).
    Provider(&'static str),
    /// nv-stx-lb (E-07: `storage.rpc` on the Control plane; S5.6-3a).
    Lb,
    /// nv-stx-storage (E-08: a peer storage node's `storage.rpc` on the Control plane, the C4 protection dial;
    /// S4.32 S5 prerequisite, the XO's ruling (b) on #3672).
    Storage,
    /// A plugin binding, whose connection the SEAM-16 broker opens for it (E-12: CP-001's notification destination;
    /// S4.23 slice 2). The worker itself never dials (SEAM-16 INV-EXT-60).
    Binding(BindingId),
}

/// The §3.5 egress row a grant serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EgressPurpose {
    /// E-07: nv-stx-lb to `storage.rpc` (SEAM-08 `nvrpc/1` over `svc-mtls-v1`), Control plane, under the lb role.
    E07,
    /// E-08: nv-stx-storage to a peer storage node's `storage.rpc` (SEAM-08 C4 `PEER` over `svc-mtls-v1`), Control
    /// plane, enabled by protection placement (S4.32: the coordinator's dial to the one configured address of the
    /// peer node; fabric endpoints and `storage.xfer.compat` are not dialled through this row yet).
    E08,
    /// E-10: CP-006's export to an OTLP destination the node's `S/observability/config` names (S4.22 S2b-2).
    E10,
    /// E-12: CP-001's notifications to one authenticated HTTPS destination, dialled by the SEAM-16 broker for the
    /// binding (S4.23 slice 2).
    E12,
    /// E-16: an admitted NVIDIA adapter to its configured platform endpoint (S4.28 R2: `nvi-11-bmc`, owner
    /// `Provider("nvi-11-bmc")`, to the one configured BMC address: a literal `Addr`, https on 443,
    /// redirects `Deny`; never a `Host` name or a `Cidr`).
    E16,
    /// E-17: nv-stx-console to a marketplace or private registry.
    E17,
    /// E-18: nv-stx-console's package import from a configured source.
    E18,
}

impl EgressPurpose {
    /// The §3.5 row name.
    pub const fn as_str(self) -> &'static str {
        match self {
            EgressPurpose::E07 => "E-07",
            EgressPurpose::E08 => "E-08",
            EgressPurpose::E10 => "E-10",
            EgressPurpose::E12 => "E-12",
            EgressPurpose::E16 => "E-16",
            EgressPurpose::E17 => "E-17",
            EgressPurpose::E18 => "E-18",
        }
    }
}

/// An IP network: `addr` with its first `prefix` bits significant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpNet {
    /// The network address.
    pub addr: IpAddr,
    /// The prefix length (0..=32 for IPv4, 0..=128 for IPv6).
    pub prefix: u8,
}

impl IpNet {
    /// Whether `ip` lies in this network (an address of the other family never does).
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => prefix_eq(
                u128::from(n.to_bits()),
                u128::from(a.to_bits()),
                32,
                self.prefix,
            ),
            (IpAddr::V6(n), IpAddr::V6(a)) => prefix_eq(n.to_bits(), a.to_bits(), 128, self.prefix),
            _ => false,
        }
    }
}

/// Whether the first `prefix` of `width` bits of `a` and `b` agree; a prefix longer than the width never matches.
fn prefix_eq(a: u128, b: u128, width: u32, prefix: u8) -> bool {
    let prefix = u32::from(prefix);
    if prefix > width {
        return false;
    }
    let drop = width.saturating_sub(prefix);
    a.checked_shr(drop).unwrap_or(0) == b.checked_shr(drop).unwrap_or(0)
}

/// A grant's destination (§3.5 `Destination`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    /// A DNS name and port: every resolved address is judged, and private space is never admitted through it.
    Host {
        /// The exact DNS name.
        name: String,
        /// The port.
        port: u16,
    },
    /// One literal address.
    Addr(SocketAddr),
    /// A literal network and an inclusive port range.
    Cidr {
        /// The network.
        net: IpNet,
        /// The first and last port admitted.
        ports: (u16, u16),
    },
}

/// What a caller asks [`connect`] to dial; it must be the grant's destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// A name and port (only under a `Host` grant).
    Host {
        /// The DNS name.
        name: String,
        /// The port.
        port: u16,
    },
    /// A literal address (under an `Addr` or `Cidr` grant).
    Addr(SocketAddr),
}

/// The identity the server must prove (§3.5 `ServerIdentity`): the DNS name its certificate must cover, and which trust
/// anchors verify it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerIdentity {
    /// The expected DNS name (the TLS server name and the SAN checked).
    pub dns_name: String,
    /// Which explicit anchors verify the chain (for the console, `ca_file:<name>`); never the OS store
    /// (SEAM-01 INV-WS-53).
    pub trust_anchor: String,
}

impl ServerIdentity {
    /// The TLS server name for [`Self::dns_name`]; an IP literal or a malformed name is refused.
    ///
    /// # Errors
    /// [`NetError::EgressDenied`] with [`EgressDenial::Mismatch`].
    pub fn server_name(&self) -> Result<ServerName<'static>, NetError> {
        match ServerName::try_from(self.dns_name.clone()) {
            Ok(n @ ServerName::DnsName(_)) => Ok(n),
            _ => Err(NetError::EgressDenied {
                reason: EgressDenial::Mismatch,
            }),
        }
    }

    /// The TLS server name under `destination` (S4.22 S2b-2): an IP literal is admitted only when it is exactly the
    /// address a literal `Addr` grant names, so the certificate must carry that IP address (an IP SAN); every other
    /// case is [`Self::server_name`].
    ///
    /// # Errors
    /// [`NetError::EgressDenied`] with [`EgressDenial::Mismatch`].
    pub fn server_name_for(
        &self,
        destination: &Destination,
    ) -> Result<ServerName<'static>, NetError> {
        match (self.dns_name.parse::<IpAddr>(), destination) {
            // SEAM-12 INV-NET-28: an IP identity is the grant's own literal address, never an address a name resolved to
            (Ok(ip), Destination::Addr(a)) if a.ip() == ip => Ok(ServerName::IpAddress(ip.into())),
            (Ok(_), _) => Err(NetError::EgressDenied {
                reason: EgressDenial::Mismatch,
            }),
            (Err(_), _) => self.server_name(),
        }
    }
}

/// Redirect handling (§3.5 `RedirectPolicy`; only `Deny` exists in this slice).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum RedirectPolicy {
    /// Every redirect is refused.
    #[default]
    Deny,
}

/// The transfer budget a grant carries (§3.5 `EgressBudget`); the caller enforces it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EgressBudget {
    /// The most concurrent connections under the grant.
    pub max_connections: u32,
    /// A read-rate ceiling in bytes per second, if any.
    pub bytes_per_s: Option<u64>,
}

/// One outbound permission (§3.5 `EgressGrant`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressGrant {
    /// SEAM-02 kind 0x0049 `xg` when the grant is a named, configured one. `None` for an ephemeral per-request grant
    /// whose holder may not mint 0x0049: the console's `[mint.kinds]` row (SEAM-01 `layers.toml`) does not include it,
    /// so its import grants are unnamed until SEAM-02 §3.2 names an issuer it may use.
    pub grant_id: Option<EgressGrantId>,
    /// The name the configuration gives the grant's destination, when the grant has no `grant_id`: the DEV-3 E-10
    /// grant is identified by (`enabled_by`, this name), the sink name (S4.22 S2b-2; nv-stx8's Q13 and nv-stx's Q14:
    /// no 0x0049 is minted before M1). See [`Self::log_id`].
    pub config_name: Option<String>,
    /// The holder.
    pub owner: EgressOwner,
    /// The egress row served.
    pub purpose: EgressPurpose,
    /// The network plane the connection uses.
    pub plane: NetworkPlane,
    /// Where it may connect.
    pub destination: Destination,
    /// What the server must prove.
    pub server_identity: ServerIdentity,
    /// The client credential presented at TLS, if any.
    pub client_identity: Option<CredentialRef>,
    /// Redirect handling (`Deny`).
    pub redirects: RedirectPolicy,
    /// The budget.
    pub budget: EgressBudget,
    /// The configuration generation that created the grant.
    pub enabled_by: ConfigGeneration,
    /// Unix milliseconds after which the grant is void; `None` never expires.
    pub expires_at: Option<u64>,
    /// Set only by [`Self::loopback_for_test`] in this crate's own tests.
    #[cfg(test)]
    test_loopback: bool,
}

impl EgressGrant {
    /// A grant with no client identity, redirects `Deny`, one connection and no rate ceiling, never expiring; the
    /// public fields may be adjusted after.
    pub fn new(
        grant_id: Option<EgressGrantId>,
        owner: EgressOwner,
        purpose: EgressPurpose,
        plane: NetworkPlane,
        destination: Destination,
        server_identity: ServerIdentity,
        enabled_by: ConfigGeneration,
    ) -> Self {
        Self {
            grant_id,
            config_name: None,
            owner,
            purpose,
            plane,
            destination,
            server_identity,
            client_identity: None,
            redirects: RedirectPolicy::Deny,
            budget: EgressBudget {
                max_connections: 1,
                bytes_per_s: None,
            },
            enabled_by,
            expires_at: None,
            #[cfg(test)]
            test_loopback: false,
        }
    }

    /// Test only: this grant's resolved addresses may be loopback. Exists in nv-stx-net's own test build only.
    #[cfg(test)]
    pub(crate) fn loopback_for_test(mut self) -> Self {
        self.test_loopback = true;
        self
    }

    fn test_loopback(&self) -> bool {
        #[cfg(test)]
        {
            self.test_loopback
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    /// The grant's identity for a log line or a refusal: the `xg_` text of `grant_id`, else `<enabled_by>/<config_name>`
    /// (the DEV-3 E-10 identity: configuration generation and sink name), else `<enabled_by>/-`. It never carries the
    /// destination (an endpoint is class S3, SEAM-18 §3.2).
    pub fn log_id(&self) -> String {
        match (&self.grant_id, &self.config_name) {
            (Some(id), _) => id.to_string(),
            (None, Some(name)) => format!("{}/{name}", self.enabled_by.get()),
            (None, None) => format!("{}/-", self.enabled_by.get()),
        }
    }

    /// What a redirect answer under this grant gets: always a refusal while only `Deny` exists.
    ///
    /// # Errors
    /// [`NetError::EgressRedirectDenied`].
    pub fn redirect(&self) -> Result<(), NetError> {
        match self.redirects {
            // SEAM-12 INV-NET-28: redirects default to Deny, and Deny is the only policy built
            RedirectPolicy::Deny => Err(NetError::EgressRedirectDenied),
        }
    }
}

/// One resolved address under a grant, as the policy sees it. Only [`connect`] builds one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedDestination {
    addr: SocketAddr,
    literal: bool,
    test_loopback: bool,
}

impl ResolvedDestination {
    /// The address about to be dialled.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Whether the grant names this address literally (`Addr` or `Cidr`), not through a DNS name.
    pub fn literal(&self) -> bool {
        self.literal
    }
}

/// A policy's admission of one resolved address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EgressPermit {
    addr: SocketAddr,
}

impl EgressPermit {
    /// The permit for `dest`. Only a [`ResolvedDestination`] (which only [`connect`] makes) can be admitted.
    pub fn for_resolved(dest: &ResolvedDestination) -> Self {
        Self { addr: dest.addr }
    }

    /// The admitted address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

/// Judges every resolved address before it is dialled (§3.5 `EgressPolicy`).
pub trait EgressPolicy: Send + Sync {
    /// Admits or refuses `dest` for `owner`.
    ///
    /// # Errors
    /// [`NetError::EgressDenied`].
    fn authorize(
        &self,
        owner: &EgressOwner,
        dest: &ResolvedDestination,
    ) -> Result<EgressPermit, NetError>;
}

/// Name resolution for [`connect`].
pub trait Resolve: Send + Sync {
    /// The addresses of `name`, each with `port`.
    ///
    /// # Errors
    /// The resolver's failure.
    fn resolve(&self, name: &str, port: u16) -> std::io::Result<Vec<SocketAddr>>;

    /// [`Resolve::resolve`] answered by `deadline` ([`connect_until`]; S4.23: a webhook call must not outlive its
    /// invocation). The default refuses a passed deadline and then calls `resolve`, so it bounds nothing that stalls:
    /// a resolver that can stall overrides it, as [`SystemResolver`] does.
    ///
    /// # Errors
    /// `TimedOut` when `deadline` came first; `WouldBlock` when no lookup may start now; else the resolver's failure.
    fn resolve_within(
        &self,
        name: &str,
        port: u16,
        deadline: Instant,
    ) -> std::io::Result<Vec<SocketAddr>> {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.resolve(name, port)
    }
}

/// The production resolver: std `ToSocketAddrs` (the system resolver).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve(&self, name: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok((name, port).to_socket_addrs()?.collect())
    }

    /// The blocking lookup runs on a detached thread under one of [`LOOKUP_CAP`] process-wide slots; the caller
    /// waits until `deadline` and no longer. A lookup still stalled then (glibc waits about 5 s per attempt per
    /// nameserver) keeps its thread and slot until the system resolver gives up, and its answer is dropped.
    fn resolve_within(
        &self,
        name: &str,
        port: u16,
        deadline: Instant,
    ) -> std::io::Result<Vec<SocketAddr>> {
        let name = name.to_owned();
        lookup_within(&LOOKUP_SLOTS, LOOKUP_CAP, deadline, move || {
            Ok((name.as_str(), port).to_socket_addrs()?.collect())
        })
    }
}

/// At most this many [`SystemResolver::resolve_within`] lookups are outstanding in a process, those abandoned at
/// their deadline included; past it a lookup is refused at once (`WouldBlock`) rather than given another thread.
pub const LOOKUP_CAP: usize = 16;

/// The outstanding [`SystemResolver`] lookups (at most [`LOOKUP_CAP`]).
static LOOKUP_SLOTS: AtomicUsize = AtomicUsize::new(0);

/// One taken lookup slot, given back when its lookup thread ends (or when the thread never started).
struct LookupSlot(&'static AtomicUsize);

impl Drop for LookupSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Runs `lookup` on a detached thread under one of `cap` slots counted in `slots`, and waits for its answer until
/// `deadline`. `TimedOut` when the deadline came first (the thread is abandoned and gives its slot back when
/// `lookup` returns); `WouldBlock` when every slot is taken or no thread could start.
fn lookup_within<F>(
    slots: &'static AtomicUsize,
    cap: usize,
    deadline: Instant,
    lookup: F,
) -> io::Result<Vec<SocketAddr>>
where
    F: FnOnce() -> io::Result<Vec<SocketAddr>> + Send + 'static,
{
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    // the cap holds the leak of abandoned lookups: past it nothing is spawned
    if slots
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            if n < cap { n.checked_add(1) } else { None }
        })
        .is_err()
    {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    let slot = LookupSlot(slots);
    let (tx, rx) = mpsc::sync_channel(1);
    // a failed spawn drops the closure, and the slot with it
    std::thread::Builder::new()
        .name("nvstx-resolve".to_owned())
        .spawn(move || {
            let _slot = slot;
            // the caller may have stopped waiting (its deadline): the answer is then dropped
            let _ = tx.send(lookup());
        })
        .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(answer) => answer,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(io::ErrorKind::TimedOut.into()),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::other(
            "the lookup thread ended without an answer",
        )),
    }
}

/// How the production policy classes an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddrClass {
    /// Never dialled: loopback, link-local, multicast, unspecified, broadcast, other non-unicast blocks.
    Forbidden,
    /// Private or ULA: only under a literal grant.
    Private,
    /// Public unicast.
    Public,
}

/// The IPv4 address an IPv6 address stands for when it embeds one (IPv4-mapped `::ffff:0:0/96`, NAT64
/// `64:ff9b::/96`).
fn embedded_v4(a: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = a.to_ipv4_mapped() {
        return Some(v4);
    }
    let nat64 = IpNet {
        addr: IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0)),
        prefix: 96,
    };
    nat64
        .contains(IpAddr::V6(a))
        .then(|| Ipv4Addr::from_bits(u32::try_from(a.to_bits() & 0xffff_ffff).unwrap_or(0)))
}

fn in_net(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    IpNet { addr: net, prefix }.contains(ip)
}

fn class_v4(a: Ipv4Addr) -> AddrClass {
    let ip = IpAddr::V4(a);
    let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
    if a.is_loopback()
        || a.is_link_local()
        || a.is_multicast()
        || a.is_unspecified()
        || a.is_broadcast()
        || in_net(ip, v4(0, 0, 0, 0), 8)
        || in_net(ip, v4(240, 0, 0, 0), 4)
    {
        AddrClass::Forbidden
    } else if a.is_private() || in_net(ip, v4(100, 64, 0, 0), 10) {
        AddrClass::Private
    } else {
        AddrClass::Public
    }
}

fn class(ip: IpAddr) -> AddrClass {
    match ip {
        IpAddr::V4(a) => class_v4(a),
        IpAddr::V6(a) => {
            // an embedded IPv4 address is judged as itself, so ::ffff:127.0.0.1 is loopback
            if let Some(v4) = embedded_v4(a) {
                return class_v4(v4);
            }
            let v6 = |s: u16| IpAddr::V6(Ipv6Addr::new(s, 0, 0, 0, 0, 0, 0, 0));
            if a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || in_net(ip, v6(0xfe80), 10)
            {
                AddrClass::Forbidden
            } else if in_net(ip, v6(0xfc00), 7) || in_net(ip, v6(0xfec0), 10) {
                AddrClass::Private
            } else {
                AddrClass::Public
            }
        }
    }
}

/// The production policy: the only one a service's `main` constructs.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProductionPolicy;

impl EgressPolicy for ProductionPolicy {
    fn authorize(
        &self,
        _owner: &EgressOwner,
        dest: &ResolvedDestination,
    ) -> Result<EgressPermit, NetError> {
        let ip = dest.addr.ip();
        if dest.test_loopback && class(ip) == AddrClass::Forbidden && ip_is_loopback(ip) {
            return Ok(EgressPermit::for_resolved(dest));
        }
        // SEAM-12 INV-NET-28: each resolved address is checked against the grant after DNS, never only the name
        let reason = match class(ip) {
            AddrClass::Public => return Ok(EgressPermit::for_resolved(dest)),
            AddrClass::Private if dest.literal => return Ok(EgressPermit::for_resolved(dest)),
            AddrClass::Private => EgressDenial::PrivateByName,
            AddrClass::Forbidden => EgressDenial::Forbidden,
        };
        Err(NetError::EgressDenied { reason })
    }
}

/// Loopback in either family, an embedded IPv4 loopback included.
fn ip_is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_loopback(),
        IpAddr::V6(a) => a.is_loopback() || embedded_v4(a).is_some_and(|v4| v4.is_loopback()),
    }
}

/// The addresses `target` stands for under `grant`, and whether the grant names them literally; a target that is not
/// the grant's destination is refused here, before any resolution. With a `deadline` the name is resolved by it
/// ([`Resolve::resolve_within`]), and a lookup the deadline or the lookup cap cut short is
/// [`NetError::EgressUnreachable`], as a connect timeout is.
fn candidates(
    grant: &EgressGrant,
    target: &Target,
    resolver: &dyn Resolve,
    deadline: Option<Instant>,
) -> Result<(Vec<SocketAddr>, bool), NetError> {
    let deny = |reason| NetError::EgressDenied { reason };
    match (&grant.destination, target) {
        (Destination::Host { name, port }, Target::Host { name: n, port: p }) => {
            if name != n || port != p || name.is_empty() {
                return Err(deny(EgressDenial::Mismatch));
            }
            // an IP literal is a literal grant's, never a name's
            if name.parse::<IpAddr>().is_ok() {
                return Err(deny(EgressDenial::Mismatch));
            }
            let addrs = match deadline {
                None => resolver
                    .resolve(name, *port)
                    .map_err(|_| deny(EgressDenial::Unresolved))?,
                Some(d) => resolver
                    .resolve_within(name, *port, d)
                    .map_err(|e| match e.kind() {
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                            NetError::EgressUnreachable
                        }
                        _ => deny(EgressDenial::Unresolved),
                    })?,
            };
            // a resolver answer for another port is not the destination
            Ok((
                addrs.into_iter().filter(|a| a.port() == *port).collect(),
                false,
            ))
        }
        (Destination::Addr(a), Target::Addr(t)) if a == t => Ok((vec![*t], true)),
        (Destination::Cidr { net, ports }, Target::Addr(t))
            if net.contains(t.ip()) && (ports.0..=ports.1).contains(&t.port()) =>
        {
            Ok((vec![*t], true))
        }
        _ => Err(deny(EgressDenial::Mismatch)),
    }
}

/// Dials `target` under `grant`: refuses an expired grant or a target outside its destination before resolving, has
/// `policy` judge every resolved address, and connects only to authorized ones (in resolver order, each with
/// [`CONNECT_TIMEOUT`]). `now_unix_ms` is the caller's wall clock, against which `expires_at` is judged.
///
/// # Errors
/// [`NetError::EgressDenied`] when nothing may be dialled; [`NetError::EgressUnreachable`] when every authorized
/// address failed to connect.
pub fn connect(
    grant: &EgressGrant,
    target: &Target,
    policy: &dyn EgressPolicy,
    resolver: &dyn Resolve,
    now_unix_ms: u64,
) -> Result<(TcpStream, EgressPermit), NetError> {
    dial(grant, target, policy, resolver, now_unix_ms, None)
}

/// [`connect`] that dials nothing at or past `deadline` (S4.23: a broker egress inside a worker's invocation): a name
/// is resolved by `deadline` ([`Resolve::resolve_within`]), and each authorized address is tried for at most
/// [`CONNECT_TIMEOUT`] and never past `deadline`.
///
/// # Errors
/// As [`connect`]; [`NetError::EgressUnreachable`] also when `deadline` came before an answer or a connection, or
/// when the resolver refused to start a lookup (its cap).
pub fn connect_until(
    grant: &EgressGrant,
    target: &Target,
    policy: &dyn EgressPolicy,
    resolver: &dyn Resolve,
    now_unix_ms: u64,
    deadline: Instant,
) -> Result<(TcpStream, EgressPermit), NetError> {
    dial(grant, target, policy, resolver, now_unix_ms, Some(deadline))
}

fn dial(
    grant: &EgressGrant,
    target: &Target,
    policy: &dyn EgressPolicy,
    resolver: &dyn Resolve,
    now_unix_ms: u64,
    deadline: Option<Instant>,
) -> Result<(TcpStream, EgressPermit), NetError> {
    if grant.expires_at.is_some_and(|t| now_unix_ms >= t) {
        return Err(NetError::EgressDenied {
            reason: EgressDenial::Expired,
        });
    }
    // every address the lookup gave is judged below and that same address is dialled: none is resolved again
    let (addrs, literal) = candidates(grant, target, resolver, deadline)?;
    let mut denial = EgressDenial::Unresolved;
    let mut tried = false;
    for addr in addrs {
        let dest = ResolvedDestination {
            addr,
            literal,
            test_loopback: grant.test_loopback(),
        };
        let permit = match policy.authorize(&grant.owner, &dest) {
            Ok(p) if p.addr() == addr => p,
            Ok(_) => {
                denial = EgressDenial::Mismatch;
                continue;
            }
            Err(NetError::EgressDenied { reason }) => {
                denial = reason;
                continue;
            }
            Err(e) => return Err(e),
        };
        tried = true;
        let wait = match deadline {
            None => CONNECT_TIMEOUT,
            Some(d) => match d.saturating_duration_since(Instant::now()) {
                r if r.is_zero() => return Err(NetError::EgressUnreachable),
                r => r.min(CONNECT_TIMEOUT),
            },
        };
        if let Ok(s) = TcpStream::connect_timeout(&addr, wait) {
            return Ok((s, permit));
        }
    }
    Err(if tried {
        NetError::EgressUnreachable
    } else {
        NetError::EgressDenied { reason: denial }
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A resolver that answers `ips` for any name, at the asked port, and counts its calls.
    struct Stub {
        ips: Vec<IpAddr>,
        calls: AtomicUsize,
    }

    impl Resolve for Stub {
        fn resolve(&self, _name: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self
                .ips
                .iter()
                .map(|ip| SocketAddr::new(*ip, port))
                .collect())
        }
    }

    fn stub(ips: &[&str]) -> Stub {
        Stub {
            ips: ips.iter().map(|s| s.parse().unwrap()).collect(),
            calls: AtomicUsize::new(0),
        }
    }

    fn grant(destination: Destination) -> EgressGrant {
        EgressGrant::new(
            Some(EgressGrantId::from_bytes([0x49; 16]).unwrap()),
            EgressOwner::Console,
            EgressPurpose::E18,
            NetworkPlane::External,
            destination,
            ServerIdentity {
                dns_name: "pkg.example.com".to_owned(),
                trust_anchor: "ca_file:test".to_owned(),
            },
            ConfigGeneration::FIRST,
        )
    }

    fn host(port: u16) -> (Destination, Target) {
        (
            Destination::Host {
                name: "pkg.example.com".to_owned(),
                port,
            },
            Target::Host {
                name: "pkg.example.com".to_owned(),
                port,
            },
        )
    }

    /// Whether a connection is waiting on `l` (non-blocking accept).
    fn accepted(l: &TcpListener) -> bool {
        l.set_nonblocking(true).unwrap();
        let got = l.accept().is_ok();
        l.set_nonblocking(false).unwrap();
        got
    }

    /// DENY: a Host whose name resolves to loopback, the metadata address, RFC 1918 space or an IPv4-mapped loopback
    /// is refused under the production policy, and nothing is dialled: the bound listener on the asked port accepts
    /// no connection.
    #[test]
    fn a_name_resolving_to_loopback_link_local_private_or_mapped_loopback_is_never_dialled() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        for (ip, reason) in [
            ("127.0.0.1", EgressDenial::Forbidden),
            ("169.254.169.254", EgressDenial::Forbidden),
            ("10.0.0.1", EgressDenial::PrivateByName),
            ("::ffff:127.0.0.1", EgressDenial::Forbidden),
            ("::1", EgressDenial::Forbidden),
            ("fe80::1", EgressDenial::Forbidden),
            ("fd00::1", EgressDenial::PrivateByName),
            ("100.64.0.1", EgressDenial::PrivateByName),
            ("64:ff9b::7f00:1", EgressDenial::Forbidden),
        ] {
            let (d, t) = host(port);
            let r = stub(&[ip]);
            let got = connect(&grant(d), &t, &ProductionPolicy, &r, 2);
            assert_eq!(got.err(), Some(NetError::EgressDenied { reason }), "{ip}");
            assert_eq!(r.calls.load(Ordering::SeqCst), 1, "{ip}: resolved once");
            assert!(!accepted(&l), "{ip}: nothing dialled");
        }
    }

    /// DENY before resolving: an expired grant, and a target that is not the grant's destination (another name,
    /// another port, a literal under a Host grant, an IP literal as a Host name).
    #[test]
    fn an_expired_grant_or_a_foreign_target_is_refused_before_resolution() {
        let r = stub(&["93.184.216.34"]);
        let (d, t) = host(443);
        let mut g = grant(d);
        g.expires_at = Some(1);
        assert_eq!(
            connect(&g, &t, &ProductionPolicy, &r, 2).err(),
            Some(NetError::EgressDenied {
                reason: EgressDenial::Expired
            })
        );
        let g = grant(host(443).0);
        for t in [
            Target::Host {
                name: "other.example.com".to_owned(),
                port: 443,
            },
            Target::Host {
                name: "pkg.example.com".to_owned(),
                port: 8443,
            },
            Target::Addr("93.184.216.34:443".parse().unwrap()),
        ] {
            assert_eq!(
                connect(&g, &t, &ProductionPolicy, &r, 2).err(),
                Some(NetError::EgressDenied {
                    reason: EgressDenial::Mismatch
                }),
                "{t:?}"
            );
        }
        let lit = Destination::Host {
            name: "10.0.0.1".to_owned(),
            port: 443,
        };
        let t = Target::Host {
            name: "10.0.0.1".to_owned(),
            port: 443,
        };
        assert!(connect(&grant(lit), &t, &ProductionPolicy, &r, 2).is_err());
        assert_eq!(r.calls.load(Ordering::SeqCst), 0, "never resolved");
    }

    /// ALLOW: a named public destination passes authorize; a literal private Addr grant (and a Cidr grant) passes for
    /// that address. DENY: the same private address reached by name, and loopback even when literal.
    #[test]
    fn a_public_name_and_a_literal_private_address_are_authorized() {
        let p = ProductionPolicy;
        let at = |s: &str, literal| ResolvedDestination {
            addr: s.parse().unwrap(),
            literal,
            test_loopback: false,
        };
        for a in ["93.184.216.34:443", "[2606:2800:220:1::1]:443"] {
            let d = at(a, false);
            assert_eq!(
                p.authorize(&EgressOwner::Console, &d).unwrap().addr(),
                d.addr()
            );
        }
        for a in [
            "10.0.0.1:443",
            "192.168.1.5:443",
            "[fd00::5]:443",
            "100.64.3.4:443",
        ] {
            assert!(
                p.authorize(&EgressOwner::Console, &at(a, true)).is_ok(),
                "{a}"
            );
            assert!(
                p.authorize(&EgressOwner::Console, &at(a, false)).is_err(),
                "{a}"
            );
        }
        for a in [
            "127.0.0.1:443",
            "169.254.169.254:80",
            "[::1]:443",
            "255.255.255.255:1",
        ] {
            assert!(
                p.authorize(&EgressOwner::Console, &at(a, true)).is_err(),
                "{a}"
            );
        }
        // the literal grants' own matching: Addr exactly, Cidr by network and port range
        let r = stub(&[]);
        let addr: SocketAddr = "10.0.0.1:1".parse().unwrap();
        let (c, _) = candidates(
            &grant(Destination::Addr(addr)),
            &Target::Addr(addr),
            &r,
            None,
        )
        .unwrap();
        assert_eq!(c, vec![addr]);
        let cidr = Destination::Cidr {
            net: IpNet {
                addr: "10.0.0.0".parse().unwrap(),
                prefix: 8,
            },
            ports: (1, 10),
        };
        assert!(candidates(&grant(cidr.clone()), &Target::Addr(addr), &r, None).is_ok());
        let out: SocketAddr = "11.0.0.1:1".parse().unwrap();
        assert!(candidates(&grant(cidr), &Target::Addr(out), &r, None).is_err());
    }

    /// ALLOW (test grant only): a loopback listener is dialled when the grant came from `loopback_for_test`, and the
    /// permit names the dialled address; the same grant without it is refused. A redirect is always refused.
    #[test]
    fn only_the_test_grant_reaches_loopback_and_redirects_are_denied() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (d, t) = host(port);
        let r = stub(&["127.0.0.1"]);
        assert!(connect(&grant(d.clone()), &t, &ProductionPolicy, &r, 2).is_err());
        assert!(!accepted(&l));
        let g = grant(d).loopback_for_test();
        let (_s, permit) = connect(&g, &t, &ProductionPolicy, &r, 2).unwrap();
        assert_eq!(
            permit.addr(),
            SocketAddr::new("127.0.0.1".parse().unwrap(), port)
        );
        assert!(accepted(&l));
        assert_eq!(g.redirect(), Err(NetError::EgressRedirectDenied));
    }

    /// S4.23 (DENY): `connect_until` dials nothing once its deadline has passed, though the address is authorized;
    /// (ALLOW) with time left it connects as `connect` does.
    #[test]
    fn connect_until_dials_nothing_past_its_deadline() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (d, t) = host(port);
        let r = stub(&["127.0.0.1"]);
        let g = grant(d).loopback_for_test();
        let past = Instant::now();
        assert_eq!(
            connect_until(&g, &t, &ProductionPolicy, &r, 2, past).map(|_| ()),
            Err(NetError::EgressUnreachable)
        );
        assert!(!accepted(&l));
        let soon = Instant::now() + Duration::from_secs(5);
        assert!(connect_until(&g, &t, &ProductionPolicy, &r, 2, soon).is_ok());
        assert!(accepted(&l));
    }

    /// How long a stalled lookup in these tests holds its thread: far past every deadline they set.
    const STALL: Duration = Duration::from_secs(10);
    /// What a bounded call may take past its deadline here (thread start on a loaded host); far under [`STALL`].
    const SLACK: Duration = Duration::from_secs(2);

    /// A resolver whose every lookup stalls for [`STALL`], run on the real thread path ([`lookup_within`]) under its
    /// own slots, so the process-wide [`LOOKUP_SLOTS`] stay the cap test's alone.
    struct Stalling;

    static STALLING_SLOTS: AtomicUsize = AtomicUsize::new(0);

    impl Resolve for Stalling {
        fn resolve(&self, _name: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
            std::thread::sleep(STALL);
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
        }

        fn resolve_within(
            &self,
            _name: &str,
            port: u16,
            deadline: Instant,
        ) -> io::Result<Vec<SocketAddr>> {
            lookup_within(&STALLING_SLOTS, LOOKUP_CAP, deadline, move || {
                std::thread::sleep(STALL);
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
            })
        }
    }

    /// S4.23 XO MAJOR (DENY): a lookup that stalls far past its deadline ends as `TimedOut` by that deadline, not
    /// when the lookup gives up; (ALLOW) a lookup that answers in time is returned as it answered.
    #[test]
    fn a_stalled_lookup_times_out_at_its_deadline() {
        static SLOTS: AtomicUsize = AtomicUsize::new(0);
        let start = Instant::now();
        let deadline = start + Duration::from_millis(200);
        let got = lookup_within(&SLOTS, LOOKUP_CAP, deadline, || {
            std::thread::sleep(STALL);
            Ok(Vec::new())
        });
        let took = start.elapsed();
        assert!(
            took < Duration::from_millis(200) + SLACK,
            "the stalled lookup held the caller {took:?}"
        );
        assert!(took >= Duration::from_millis(200), "{took:?}");
        assert_eq!(got.map_err(|e| e.kind()), Err(io::ErrorKind::TimedOut));
        let a: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let soon = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            lookup_within(&SLOTS, LOOKUP_CAP, soon, move || Ok(vec![a])).unwrap(),
            vec![a]
        );
    }

    /// S4.23 XO MAJOR (DENY): `connect_until` under a resolver that stalls returns the connect-timeout error
    /// (`EgressUnreachable`) by its deadline, 200 ms out, though the stalled answer would be authorized.
    #[test]
    fn connect_until_under_a_stalled_resolver_ends_by_its_deadline() {
        let (d, t) = host(443);
        let g = grant(d).loopback_for_test();
        let start = Instant::now();
        let got = connect_until(
            &g,
            &t,
            &ProductionPolicy,
            &Stalling,
            2,
            start + Duration::from_millis(200),
        );
        let took = start.elapsed();
        assert!(
            took < Duration::from_millis(200) + SLACK,
            "the stalled resolver held the dial {took:?}"
        );
        assert_eq!(got.map(|_| ()), Err(NetError::EgressUnreachable));
    }

    /// S4.23 XO MAJOR (DENY): with [`LOOKUP_CAP`] lookups abandoned at their deadlines and still stalled, the next
    /// [`SystemResolver`] lookup, and a dial through it, are refused at once with no thread spawned; (ALLOW) once the
    /// stalled lookups end, their slots are free and the system resolver answers again. The only test that uses the
    /// process-wide slots.
    #[test]
    fn past_the_lookup_cap_a_system_lookup_is_refused_at_once() {
        let mut release = Vec::new();
        let holders: Vec<_> = (0..LOOKUP_CAP)
            .map(|_| {
                let (tx, rx) = mpsc::channel::<()>();
                release.push(tx);
                std::thread::spawn(move || {
                    let deadline = Instant::now() + Duration::from_millis(50);
                    lookup_within(&LOOKUP_SLOTS, LOOKUP_CAP, deadline, move || {
                        let _ = rx.recv_timeout(STALL);
                        Ok(Vec::new())
                    })
                    .map_err(|e| e.kind())
                })
            })
            .collect();
        for h in holders {
            assert_eq!(h.join().unwrap(), Err(io::ErrorKind::TimedOut));
        }
        assert_eq!(LOOKUP_SLOTS.load(Ordering::SeqCst), LOOKUP_CAP);
        let start = Instant::now();
        let got = SystemResolver.resolve_within("localhost", 80, start + STALL);
        assert_eq!(got.map_err(|e| e.kind()), Err(io::ErrorKind::WouldBlock));
        let name = |n: &str| Destination::Host {
            name: n.to_owned(),
            port: 80,
        };
        let g = grant(name("localhost")).loopback_for_test();
        let t = Target::Host {
            name: "localhost".to_owned(),
            port: 80,
        };
        let dialled = connect_until(&g, &t, &ProductionPolicy, &SystemResolver, 2, start + STALL);
        assert_eq!(dialled.map(|_| ()), Err(NetError::EgressUnreachable));
        assert!(
            start.elapsed() < SLACK,
            "refused at once: {:?}",
            start.elapsed()
        );
        assert_eq!(LOOKUP_SLOTS.load(Ordering::SeqCst), LOOKUP_CAP);
        drop(release);
        let freed = Instant::now() + Duration::from_secs(5);
        while LOOKUP_SLOTS.load(Ordering::SeqCst) != 0 {
            assert!(
                Instant::now() < freed,
                "the released lookups gave their slots back"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let answer = SystemResolver
            .resolve_within("localhost", 80, Instant::now() + Duration::from_secs(5))
            .unwrap();
        assert!(
            !answer.is_empty() && answer.iter().all(|a| a.port() == 80),
            "{answer:?}"
        );
    }

    /// CT-NET-19 unit (S4.22 S2b-2): the E-10 grant's identity is (generation, sink name), and its literal-IP server
    /// identity is admitted only for exactly the `Addr` the grant names (ALLOW); an IP identity under a `Host` grant or
    /// another address is refused (DENY).
    #[test]
    fn the_e10_grant_is_named_by_generation_and_sink_and_an_ip_identity_needs_its_literal() {
        let addr: SocketAddr = "10.1.2.3:4318".parse().unwrap();
        let mut g = EgressGrant::new(
            None,
            EgressOwner::Provider("cp-006"),
            EgressPurpose::E10,
            NetworkPlane::External,
            Destination::Addr(addr),
            ServerIdentity {
                dns_name: "10.1.2.3".to_owned(),
                trust_anchor: "ca_file:cp-006".to_owned(),
            },
            ConfigGeneration::new(7).unwrap(),
        );
        assert_eq!(g.log_id(), "7/-");
        g.config_name = Some("otel".to_owned());
        assert_eq!(g.log_id(), "7/otel");
        assert!(!g.log_id().contains("10.1.2.3"));
        assert_eq!(EgressPurpose::E10.as_str(), "E-10");
        assert_eq!(EgressPurpose::E07.as_str(), "E-07");
        assert_eq!(EgressPurpose::E08.as_str(), "E-08");
        assert!(matches!(
            g.server_identity.server_name_for(&g.destination),
            Ok(ServerName::IpAddress(_))
        ));
        let other = Destination::Addr("10.1.2.4:4318".parse().unwrap());
        assert!(g.server_identity.server_name_for(&other).is_err());
        assert!(g.server_identity.server_name_for(&host(4318).0).is_err());
        let named = ServerIdentity {
            dns_name: "otel.example.com".to_owned(),
            trust_anchor: "ca_file:cp-006".to_owned(),
        };
        assert!(matches!(
            named.server_name_for(&host(4318).0),
            Ok(ServerName::DnsName(_))
        ));
        assert_eq!(EgressDenial::PrivateByName.as_str(), "private_by_name");
    }

    /// S4.28 R2, the E-16 row (nvi-11-bmc to its one BMC). ALLOW: the configured literal private address on 443 is
    /// dialled under the production policy (a listener on loopback stands in, through the crate's test grant). DENY:
    /// another address, another port, a name, and any redirect are refused before resolution or by the grant.
    #[test]
    fn the_e16_grant_admits_only_its_one_literal_bmc_address() {
        let bmc: SocketAddr = "192.168.20.54:443".parse().unwrap();
        let g = EgressGrant::new(
            None,
            EgressOwner::Provider("nvi-11-bmc"),
            EgressPurpose::E16,
            NetworkPlane::Platform,
            Destination::Addr(bmc),
            ServerIdentity {
                dns_name: "192.168.20.54".to_owned(),
                trust_anchor: "pin:sha256".to_owned(),
            },
            ConfigGeneration::FIRST,
        );
        assert_eq!(EgressPurpose::E16.as_str(), "E-16");
        assert_eq!(g.redirect(), Err(NetError::EgressRedirectDenied));
        let no_dns = stub(&["192.168.20.54"]);
        for other in [
            Target::Addr("192.168.20.55:443".parse().unwrap()),
            Target::Addr("192.168.20.54:8443".parse().unwrap()),
            Target::Addr("127.0.0.1:443".parse().unwrap()),
            Target::Host {
                name: "bmc.example".to_owned(),
                port: 443,
            },
        ] {
            assert_eq!(
                connect(&g, &other, &ProductionPolicy, &no_dns, 0).map(|_| ()),
                Err(NetError::EgressDenied {
                    reason: EgressDenial::Mismatch
                }),
                "{other:?}"
            );
        }
        assert_eq!(no_dns.calls.load(Ordering::SeqCst), 0, "never resolved");
        // the literal private address is admitted by the production policy (no name stands behind it)
        let dest = ResolvedDestination {
            addr: bmc,
            literal: true,
            test_loopback: false,
        };
        assert_eq!(
            ProductionPolicy
                .authorize(&g.owner, &dest)
                .map(|p| p.addr()),
            Ok(bmc)
        );
        // and the dial reaches exactly the grant's address (a loopback stand-in, test grant only)
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let here = l.local_addr().unwrap();
        let mut g = g.loopback_for_test();
        g.destination = Destination::Addr(here);
        let (_s, permit) = connect(&g, &Target::Addr(here), &ProductionPolicy, &no_dns, 0).unwrap();
        assert_eq!(permit.addr(), here);
        assert!(accepted(&l));
    }

    /// DENY: `tls.external` with no anchor (never a fallback to any store) or a non-certificate anchor; the server name
    /// of an IP literal is refused. ALLOW: a DNS server name.
    #[test]
    fn tls_external_needs_an_explicit_anchor_and_a_dns_server_name() {
        use crate::tls::{ClientTlsPolicy, client_config};
        assert_eq!(ClientTlsPolicy::External.as_str(), "tls.external");
        assert!(client_config(ClientTlsPolicy::External, &[]).is_err());
        let junk = rustls::pki_types::CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
        assert!(client_config(ClientTlsPolicy::External, &[junk]).is_err());
        let id = |n: &str| ServerIdentity {
            dns_name: n.to_owned(),
            trust_anchor: "ca_file:x".to_owned(),
        };
        assert!(id("pkg.example.com").server_name().is_ok());
        assert!(id("10.0.0.1").server_name().is_err());
        assert!(id("").server_name().is_err());
    }
}
