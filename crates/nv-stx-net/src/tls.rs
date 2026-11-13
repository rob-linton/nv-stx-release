//! Listener TLS policy and `rustls::ServerConfig` builders (SEAM-12 §3.6, §3.19 `src/tls.rs`).
//!
//! Three policies are built; every other one returns [`TlsConfigError::PolicyNotImplemented`], never a weaker
//! configuration:
//! * `tls.mgmt` (`agent.mgmt`, SEAM-13 `mgmt-tls-v1`), for WP-D0-05 S4;
//! * `tls.s3` (`lb.s3`, `lb.s3.proxied`, SEAM-13 `endpoint-tls-v1`), for the lb READY milestone (WP-D0-16 P5-3d);
//! * `tls.console` (`console.api`, SEAM-13 `console-tls-v1`), for WP-D0-10 slice 1: administrator sessions without a
//!   client certificate. The card channel route's client-certificate half (S1.9 C1b-1) is
//!   [`console_server_config`]: the same row plus an optional client certificate under the caller's verifier (the
//!   device-management CA).
//!
//! Server identity has two shapes (SEAM-12 owner ruling, 3 November 2026):
//! * [`ServerIdentity::Endpoints`]: an endpoint-bearing listener (`lb.s3`). It selects the certificate by SNI, and a
//!   ClientHello without SNI, or with an unknown one, fails (INV-NET-25: no default certificate, no default namespace).
//! * [`ServerIdentity::Node`]: a listener with exactly one node identity (`agent.mgmt`). It serves that identity with
//!   or without SNI, because pinned clients connect by IP address. It never selects by SNI, and fails the handshake
//!   when the source has no certificate.
//!
//! A refused ClientHello gets no certificate. With the pinned rustls 0.23.46 the alert for a withheld certificate is
//! `access_denied` (`server/hs.rs`, "no server certificate chain resolved"), not `unrecognized_name` or
//! `no_application_protocol`: SEAM-12 §3.6 records that as the M0 qualification, and the handshake tests assert it.
//!
//! Certificates come from SEAM-13 as `rustls::sign::CertifiedKey`
//! (`nv_stx_identity::tls::mgmt::mgmt_certified_key` for `tls.mgmt`). For the bed and development profile only, the
//! feature `bed-file-identity` adds [`bed_file::BedFileResolver`], a file-backed [`CertResolver`] (INV-NET-37). This
//! crate never depends on `nv-stx-identity`.

use core::fmt;
use core::time::Duration;
use std::sync::Arc;
use std::time::Instant;

use rustls::crypto::{CryptoProvider, GetRandomFailed, SupportedKxGroup, aws_lc_rs};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{
    ClientHello, NoServerSessionStorage, ProducesTickets, ResolvesServerCert,
    ServerSessionMemoryCache,
};
use rustls::sign::CertifiedKey;
use rustls::ticketer::TicketRotator;
use rustls::{NoKeyLog, ServerConfig};

#[cfg(all(feature = "bed-file-identity", unix))]
pub mod bed_file;
#[cfg(feature = "nts")]
pub mod nts_ke;

/// A listener TLS policy (SEAM-12 §3.6 policy table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TlsPolicyId {
    /// `tls.s3`: `lb.s3`, `lb.s3.proxied` (SEAM-13 `endpoint-tls-v1`).
    S3,
    /// `tls.mgmt`: `agent.mgmt`, `agent.mgmt.cluster` (SEAM-13 `mgmt-tls-v1`).
    Mgmt,
    /// `tls.console`: `console.api` (SEAM-13 `console-tls-v1`).
    Console,
    /// `tls.service`: service mTLS listeners (SEAM-13 `svc-mtls-v1`).
    Service,
    /// `tls.kms`: `kms.client`, `kms.peer` (SEAM-13 `kms-mtls-v1`).
    Kms,
    /// `tls.quic`: `lb.telemetry.wt`.
    Quic,
}

impl TlsPolicyId {
    /// The policy ID text (`tls.mgmt`, ...).
    pub const fn name(self) -> &'static str {
        match self {
            TlsPolicyId::S3 => "tls.s3",
            TlsPolicyId::Mgmt => "tls.mgmt",
            TlsPolicyId::Console => "tls.console",
            TlsPolicyId::Service => "tls.service",
            TlsPolicyId::Kms => "tls.kms",
            TlsPolicyId::Quic => "tls.quic",
        }
    }
}

impl fmt::Display for TlsPolicyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The `tls.mgmt` key-exchange groups, the server preference order of the §3.6 row ("same preference order as
/// `tls.s3`"): X25519MLKEM768, X25519, secp256r1. Hybrid preferred, classical permitted, nothing else; the aws-lc-rs
/// default list differs, so it is replaced, never reused.
pub static MGMT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    aws_lc_rs::kx_group::X25519MLKEM768,
    aws_lc_rs::kx_group::X25519,
    aws_lc_rs::kx_group::SECP256R1,
];

/// The `tls.s3` key-exchange groups, in server preference order (§3.6 row): X25519MLKEM768 (supported by the pinned
/// aws-lc-rs provider), X25519, secp256r1. Hybrid is a preference, never required of S3 clients (MVP §10 L730).
pub static S3_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    aws_lc_rs::kx_group::X25519MLKEM768,
    aws_lc_rs::kx_group::X25519,
    aws_lc_rs::kx_group::SECP256R1,
];

/// The `tls.mgmt` ALPN tokens, in server preference order (§3.6 ALPN registry: management `h2`, `http/1.1`).
pub const MGMT_ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// The `tls.s3` ALPN tokens: `http/1.1` only (SEAM-07 OD-S3-04 default (a): HTTP/2 only after per-stream authority
/// checks are qualified). A ClientHello with no ALPN extension is served as `http/1.1` (§3.6); one that offers ALPN
/// without `http/1.1` is refused by rustls with `no_application_protocol`.
pub const S3_ALPN: [&[u8]; 1] = [b"http/1.1"];

/// The `tls.console` key-exchange groups: "same preference order as `tls.s3`" (§3.6 row): X25519MLKEM768, X25519,
/// secp256r1.
pub static CONSOLE_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    aws_lc_rs::kx_group::X25519MLKEM768,
    aws_lc_rs::kx_group::X25519,
    aws_lc_rs::kx_group::SECP256R1,
];

/// The `tls.console` ALPN tokens, in server preference order (SEAM-13 `console-tls-v1`: `h2`, `http/1.1`). As in
/// `mgmt-tls-v1`, which `console-tls-v1` follows except where it says otherwise, ALPN is required: a ClientHello
/// offering neither gets no certificate. A server that speaks only one of them may narrow `alpn_protocols`.
pub const CONSOLE_ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// The `tls.service` key-exchange groups (§3.6 row): `X25519MLKEM768` then `X25519`, nothing else (both ends are
/// nv-stx builds with the M0-pinned provider).
pub static SERVICE_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    aws_lc_rs::kx_group::X25519MLKEM768,
    aws_lc_rs::kx_group::X25519,
];

/// Sessions the `tls.console` server keeps for resumption: an in-memory cache of this configuration only, so a ticket
/// never outlives the process or resumes under another configuration (§3.6 row: resumption allowed).
pub const CONSOLE_SESSION_CACHE: usize = 256;

/// `tls.s3` ticket-key rotation period in seconds (SEAM-13 §3.25 `identity.endpoint.ticket_key_rotation_s`, 1 h). The
/// rustls rotator accepts a ticket for at most two periods (2 h), inside the 4 h `ticket_lifetime_s`.
pub const S3_TICKET_ROTATION_S: u32 = 3600;

/// The one certificate of a node-identity listener (for `agent.mgmt`, the SEAM-13 `mgmt` chain). `None` means the
/// listener has no usable identity now; the handshake then fails.
pub trait NodeCertSource: Send + Sync + fmt::Debug {
    /// The current certificate and its signing key.
    fn current(&self) -> Option<Arc<CertifiedKey>>;
}

/// The certificates of an endpoint-bearing listener, selected by SNI (SEAM-12 §3.19; SEAM-13 implements it, and
/// [`bed_file::BedFileResolver`] stands in for the bed). `None` for an unknown SNI: the handshake then fails, with no
/// default certificate.
///
/// Interim signature: the `(ListenerId, AliasName)` key and the `EndpointId` of §3.19 arrive with `registry.rs` and
/// `endpoint.rs`; until then the alias is the SNI text, which rustls has already lowercased.
pub trait CertResolver: Send + Sync + fmt::Debug {
    /// The certificate for alias `sni`.
    fn resolve(&self, sni: &str) -> Option<Arc<CertifiedKey>>;
}

/// Where a listener's server certificate comes from.
#[derive(Debug, Clone)]
pub enum ServerIdentity {
    /// An endpoint-bearing listener: certificates selected by SNI; no SNI or an unknown SNI fails (INV-NET-25).
    Endpoints(Arc<dyn CertResolver>),
    /// A node-identity listener: its one certificate, with or without SNI.
    Node(Arc<dyn NodeCertSource>),
}

/// Why a server configuration could not be built. These are build-time refusals of the caller's request, not
/// handshake outcomes, so they carry no `NET_*` code.
#[derive(Debug)]
#[non_exhaustive]
pub enum TlsConfigError {
    /// This crate does not build the policy yet. Nothing weaker is offered in its place.
    PolicyNotImplemented(TlsPolicyId),
    /// The identity shape does not fit the policy (`tls.mgmt` takes [`ServerIdentity::Node`] only, `tls.s3`
    /// [`ServerIdentity::Endpoints`] only).
    IdentityMismatch(TlsPolicyId),
    /// rustls refused the configuration.
    Tls(rustls::Error),
}

impl fmt::Display for TlsConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsConfigError::PolicyNotImplemented(p) => {
                write!(f, "TLS policy {p} is not implemented")
            }
            TlsConfigError::IdentityMismatch(p) => {
                write!(f, "TLS policy {p} does not take this server identity")
            }
            TlsConfigError::Tls(e) => write!(f, "TLS configuration rejected: {e}"),
        }
    }
}

impl std::error::Error for TlsConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            TlsConfigError::Tls(e) => Some(e),
            _ => None,
        }
    }
}

/// The certificate an endpoint-bearing listener serves for `sni`: none without SNI (INV-NET-25), else the resolver's.
pub fn endpoint_cert(sni: Option<&str>, resolver: &dyn CertResolver) -> Option<Arc<CertifiedKey>> {
    // SEAM-12 INV-NET-25: no SNI, no certificate; there is no default endpoint or namespace.
    resolver.resolve(sni?)
}

/// The certificate a node-identity listener serves: none unless the ClientHello offered a token of `alpn`
/// (§3.6: a ClientHello without a supported ALPN is refused), else the source's current one.
pub fn node_cert(
    offered_alpn: &[&[u8]],
    alpn: &[&[u8]],
    source: &dyn NodeCertSource,
) -> Option<Arc<CertifiedKey>> {
    // SEAM-12 INV-NET-38: with the pinned rustls 0.23.46 a missing ALPN cannot be refused by configuration, so the
    // certificate is withheld and the handshake fails (alert `access_denied`, qualified at M0).
    if !offered_alpn.iter().any(|p| alpn.contains(p)) {
        return None;
    }
    source.current()
}

/// `ResolvesServerCert` for [`ServerIdentity::Endpoints`].
#[derive(Debug)]
pub struct SniRequired(pub Arc<dyn CertResolver>);

impl ResolvesServerCert for SniRequired {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        endpoint_cert(hello.server_name(), self.0.as_ref())
    }
}

/// `ResolvesServerCert` for [`ServerIdentity::Node`], requiring one of `alpn`.
#[derive(Debug)]
pub struct NodeIdentity {
    source: Arc<dyn NodeCertSource>,
    alpn: &'static [&'static [u8]],
}

impl ResolvesServerCert for NodeIdentity {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let offered: Vec<&[u8]> = hello.alpn().map(Iterator::collect).unwrap_or_default();
        node_cert(&offered, self.alpn, self.source.as_ref())
    }
}

/// The aws-lc-rs provider restricted to `groups`.
fn provider(groups: &[&'static dyn SupportedKxGroup]) -> CryptoProvider {
    CryptoProvider {
        kx_groups: groups.to_vec(),
        ..aws_lc_rs::default_provider()
    }
}

/// The oldest a `tls.s3` ticket key may be and still open a ticket: two rotation periods (2 h, inside SEAM-13 §3.25's
/// 4 h `ticket_lifetime_s`). A ticket is never older than the key that sealed it, so this bounds the ticket's age too.
const S3_TICKET_KEY_MAX_AGE: Duration =
    Duration::from_secs((S3_TICKET_ROTATION_S as u64).saturating_mul(2));

/// One ticket key of a `tls.s3` rotator. The pinned aws-lc-rs provider exposes no single-key ticketer, only
/// `Ticketer::new()`, itself a 6 h rotator; the outer [`TicketRotator`] replaces each of these every 1 h, so the inner
/// one never rolls and acts as one key.
///
/// The outer rotator rolls lazily, on the next encrypt or decrypt after its period, and keeps the replaced key as
/// `previous` until the roll after that. On a configuration that saw no handshake for hours, that `previous` key would
/// still open its old tickets, so each key also refuses to decrypt once it is older than [`S3_TICKET_KEY_MAX_AGE`] on
/// the monotonic clock (a wall-clock step cannot extend it); the client then gets a full handshake.
#[derive(Debug)]
struct TicketKey {
    inner: Arc<dyn ProducesTickets>,
    born: Instant,
}

impl TicketKey {
    /// Decrypts `cipher` as of `now`: nothing once the key is older than [`S3_TICKET_KEY_MAX_AGE`].
    fn decrypt_at(&self, cipher: &[u8], now: Instant) -> Option<Vec<u8>> {
        // SEAM-12 INV-NET-17: a tls.s3 ticket is accepted for at most two rotation periods, idle or not.
        if now.saturating_duration_since(self.born) > S3_TICKET_KEY_MAX_AGE {
            return None;
        }
        self.inner.decrypt(cipher)
    }
}

impl ProducesTickets for TicketKey {
    fn enabled(&self) -> bool {
        self.inner.enabled()
    }
    fn lifetime(&self) -> u32 {
        self.inner.lifetime()
    }
    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.inner.encrypt(plain)
    }
    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        self.decrypt_at(cipher, Instant::now())
    }
}

/// The `TicketRotator` generator for `tls.s3`: a fresh random ticket key.
fn s3_ticket_key() -> Result<Box<dyn ProducesTickets>, GetRandomFailed> {
    aws_lc_rs::Ticketer::new()
        .map(|inner| {
            Box::new(TicketKey {
                inner,
                born: Instant::now(),
            }) as Box<dyn ProducesTickets>
        })
        .map_err(|_| GetRandomFailed)
}

/// The `tls.console` configuration of `console.api` with the card channel route's client-certificate half (SEAM-12
/// §3.6 `tls.console` row; SEAM-13 `console-tls-v1`; SEAM-23 §3.8 and owner ruling R-C4, 7 November 2026): everything
/// [`server_config`] builds for `tls.console`, plus `clients`, the verifier of an OPTIONAL client certificate (the
/// card's management credential under the console's device-management CA). Administrators keep connecting without
/// one; the channel route, not the TLS layer, requires it.
///
/// # Errors
/// [`TlsConfigError::IdentityMismatch`] for [`ServerIdentity::Endpoints`]; [`TlsConfigError::Tls`] for a verifier that
/// makes a client certificate mandatory (it would lock administrators out) or a configuration rustls refuses.
pub fn console_server_config(
    identity: ServerIdentity,
    clients: Arc<dyn ClientCertVerifier>,
) -> Result<ServerConfig, TlsConfigError> {
    let ServerIdentity::Node(source) = identity else {
        return Err(TlsConfigError::IdentityMismatch(TlsPolicyId::Console));
    };
    if clients.client_auth_mandatory() {
        return Err(TlsConfigError::Tls(rustls::Error::General(
            "tls.console takes an optional client certificate only".into(),
        )));
    }
    console_config(source, Some(clients))
}

/// The `tls.service` configuration of a node-identity service listener (SEAM-12 §3.6 `tls.service` row, SEAM-13
/// `svc-mtls-v1`; first used by `verifier.api` 0x0040): mutual TLS under `clients`, the caller's SEAM-13 verifier,
/// which must make a client certificate mandatory.
/// * TLS 1.3 only; groups [`SERVICE_KX_GROUPS`]; ALPN `alpn` (the listener's one protocol, for example `nvid/1`),
///   required: a ClientHello offering none of it gets no certificate;
/// * no early data (INV-NET-06);
/// * no resumption: no tickets and no session cache (the row allows resumption for the same peer identity; this
///   builder does not offer it yet, which is stricter, never weaker);
/// * no key log.
///
/// [`server_config`] still answers [`TlsConfigError::PolicyNotImplemented`] for `tls.service`, because it has no
/// client verifier to take.
///
/// # Errors
/// [`TlsConfigError::IdentityMismatch`] for [`ServerIdentity::Endpoints`]; [`TlsConfigError::Tls`] for a verifier that
/// does not require a client certificate, an empty `alpn` or a configuration rustls refuses.
pub fn service_server_config(
    identity: ServerIdentity,
    clients: Arc<dyn ClientCertVerifier>,
    alpn: &'static [&'static [u8]],
) -> Result<ServerConfig, TlsConfigError> {
    let ServerIdentity::Node(source) = identity else {
        return Err(TlsConfigError::IdentityMismatch(TlsPolicyId::Service));
    };
    // tls.service is mutual TLS (SEAM-12 §3.6): a verifier that lets a peer in without a certificate is refused.
    if !clients.client_auth_mandatory() {
        return Err(TlsConfigError::Tls(rustls::Error::General(
            "tls.service requires a client certificate".into(),
        )));
    }
    if alpn.is_empty() {
        return Err(TlsConfigError::Tls(rustls::Error::General(
            "tls.service needs the listener's ALPN".into(),
        )));
    }
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(provider(SERVICE_KX_GROUPS)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsConfigError::Tls)?
        .with_client_cert_verifier(clients)
        .with_cert_resolver(Arc::new(NodeIdentity { source, alpn }));
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    // SEAM-12 INV-NET-06: 0-RTT is refused on every listener.
    cfg.max_early_data_size = 0;
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.key_log = Arc::new(NoKeyLog);
    Ok(cfg)
}

/// The `tls.mgmt` configuration of `agent.mgmt` with the SEAM-13 §3.13.1 service-client sub-profile: everything
/// [`server_config`] builds for `tls.mgmt` (node identity, TLS 1.3, ALPN required, no early data, no resumption, no
/// key log), plus `clients`, the verifier of an OPTIONAL client certificate (a service caller's `svc` leaf, for
/// example CP-023's `plugin-worker/q/cp-023` on the KMS relay route, SEAM-17 §3.21.3). Human callers keep connecting
/// without one and authenticate with sessions; the route, not the TLS layer, decides which caller it accepts.
///
/// # Errors
/// [`TlsConfigError::IdentityMismatch`] for [`ServerIdentity::Endpoints`]; [`TlsConfigError::Tls`] for a verifier that
/// makes a client certificate mandatory (it would lock administrators out) or a configuration rustls refuses.
pub fn mgmt_server_config(
    identity: ServerIdentity,
    clients: Arc<dyn ClientCertVerifier>,
) -> Result<ServerConfig, TlsConfigError> {
    let ServerIdentity::Node(source) = identity else {
        return Err(TlsConfigError::IdentityMismatch(TlsPolicyId::Mgmt));
    };
    if clients.client_auth_mandatory() {
        return Err(TlsConfigError::Tls(rustls::Error::General(
            "tls.mgmt takes an optional client certificate only".into(),
        )));
    }
    mgmt_config(source, Some(clients))
}

fn mgmt_config(
    source: Arc<dyn NodeCertSource>,
    clients: Option<Arc<dyn ClientCertVerifier>>,
) -> Result<ServerConfig, TlsConfigError> {
    let builder = ServerConfig::builder_with_provider(Arc::new(provider(MGMT_KX_GROUPS)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsConfigError::Tls)?;
    let builder = match clients {
        Some(v) => builder.with_client_cert_verifier(v),
        None => builder.with_no_client_auth(),
    };
    let mut cfg = builder.with_cert_resolver(Arc::new(NodeIdentity {
        source,
        alpn: &MGMT_ALPN,
    }));
    cfg.alpn_protocols = MGMT_ALPN.iter().map(|p| p.to_vec()).collect();
    // SEAM-12 INV-NET-06: 0-RTT is refused on every listener.
    cfg.max_early_data_size = 0;
    // SEAM-12 INV-NET-38: tls.mgmt has no resumption: no TLS 1.3 tickets and no stateful session cache.
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.key_log = Arc::new(NoKeyLog);
    Ok(cfg)
}

fn console_config(
    source: Arc<dyn NodeCertSource>,
    clients: Option<Arc<dyn ClientCertVerifier>>,
) -> Result<ServerConfig, TlsConfigError> {
    let builder = ServerConfig::builder_with_provider(Arc::new(provider(CONSOLE_KX_GROUPS)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsConfigError::Tls)?;
    let builder = match clients {
        Some(v) => builder.with_client_cert_verifier(v),
        None => builder.with_no_client_auth(),
    };
    let mut cfg = builder.with_cert_resolver(Arc::new(NodeIdentity {
        source,
        alpn: &CONSOLE_ALPN,
    }));
    cfg.alpn_protocols = CONSOLE_ALPN.iter().map(|p| p.to_vec()).collect();
    // SEAM-12 INV-NET-06: 0-RTT is refused on every listener.
    cfg.max_early_data_size = 0;
    // Resumption is allowed on tls.console (§3.6 row), from this configuration's own memory only: the builder's
    // ticketer produces no stateless tickets, so no ticket key exists that another process could open. The channel
    // route refuses a resumed session (SEAM-23 §3.8: no resumption across credential generations).
    cfg.session_storage = ServerSessionMemoryCache::new(CONSOLE_SESSION_CACHE);
    cfg.send_tls13_tickets = 1;
    cfg.key_log = Arc::new(NoKeyLog);
    Ok(cfg)
}

/// The `rustls::ServerConfig` of a listener under `policy` (SEAM-12 §3.6, §3.19).
///
/// `tls.mgmt` (with [`ServerIdentity::Node`]):
/// * TLS 1.3 only; groups [`MGMT_KX_GROUPS`]; ALPN [`MGMT_ALPN`], required;
/// * no early data (`max_early_data_size = 0`, INV-NET-06);
/// * no resumption: no tickets and no session cache (owner ruling, 3 November 2026: management traffic gains nothing,
///   and a ticket would outlive a revocation);
/// * no client certificate (human callers use sessions; the SEAM-13 §3.13.1 service-client sub-profile, an optional
///   client certificate, is [`mgmt_server_config`]);
/// * no key log.
///
/// `tls.s3` (with [`ServerIdentity::Endpoints`]):
/// * TLS 1.3 only in SEAM-12 0.5 (the workspace builds rustls without `tls12`; the 1.2 AEAD floor of SEAM-07 OD-S3-05
///   is open); groups [`S3_KX_GROUPS`]; ALPN [`S3_ALPN`], a missing ALPN tolerated as `http/1.1`;
/// * SNI required: no SNI or an unknown alias gets no certificate (INV-NET-25);
/// * no early data (INV-NET-06);
/// * resumption within this configuration only: each call builds its own ticket rotator ([`S3_TICKET_ROTATION_S`]),
///   so one `ServerConfig` serves one endpoint certificate generation (SEAM-13 §3.18 rule 1) and a ticket never
///   resumes under another configuration; rustls also refuses a ticket under another SNI (INV-NET-17); no stateful
///   session cache;
/// * no client certificate (SigV4 in HTTP); no key log.
///
/// `tls.console` (with [`ServerIdentity::Node`]: the one logical console identity, served with or without SNI):
/// * TLS 1.3 only; groups [`CONSOLE_KX_GROUPS`]; ALPN [`CONSOLE_ALPN`], required;
/// * no early data (INV-NET-06);
/// * resumption within this configuration only: a stateful in-memory cache of [`CONSOLE_SESSION_CACHE`] sessions and
///   no stateless tickets, so nothing resumes in another process or configuration;
/// * no client certificate (administrators use sessions; the card channel route's optional client certificate is
///   [`console_server_config`]); no key log.
///
/// # Errors
/// [`TlsConfigError::PolicyNotImplemented`] for every other policy, [`TlsConfigError::IdentityMismatch`] for the
/// wrong identity shape, [`TlsConfigError::Tls`] if rustls refuses the configuration.
pub fn server_config(
    policy: TlsPolicyId,
    identity: ServerIdentity,
) -> Result<ServerConfig, TlsConfigError> {
    match (policy, identity) {
        (TlsPolicyId::Mgmt, ServerIdentity::Node(source)) => mgmt_config(source, None),
        (TlsPolicyId::S3, ServerIdentity::Endpoints(resolver)) => {
            let mut cfg = ServerConfig::builder_with_provider(Arc::new(provider(S3_KX_GROUPS)))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(TlsConfigError::Tls)?
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(SniRequired(resolver)));
            cfg.alpn_protocols = S3_ALPN.iter().map(|p| p.to_vec()).collect();
            // SEAM-12 INV-NET-06: 0-RTT is refused on every listener.
            cfg.max_early_data_size = 0;
            // SEAM-12 INV-NET-17: a ticket rotator of this configuration only (one endpoint certificate generation).
            cfg.ticketer = Arc::new(
                TicketRotator::new(S3_TICKET_ROTATION_S, s3_ticket_key)
                    .map_err(TlsConfigError::Tls)?,
            );
            cfg.send_tls13_tickets = 2;
            cfg.session_storage = Arc::new(NoServerSessionStorage {});
            cfg.key_log = Arc::new(NoKeyLog);
            Ok(cfg)
        }
        (TlsPolicyId::Console, ServerIdentity::Node(source)) => console_config(source, None),
        (TlsPolicyId::Mgmt | TlsPolicyId::S3 | TlsPolicyId::Console, _) => {
            Err(TlsConfigError::IdentityMismatch(policy))
        }
        // A later policy reports unsupported, never a weaker profile.
        (TlsPolicyId::Service | TlsPolicyId::Kms | TlsPolicyId::Quic, _) => {
            Err(TlsConfigError::PolicyNotImplemented(policy))
        }
    }
}

/// An outbound (client) TLS policy (WP-D3-29 task 2 slice 2, for §3.5 egress rows E-17/E-18).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientTlsPolicy {
    /// `tls.external`: an nv-stx client to a server outside the cluster, verified only against explicit anchors.
    External,
}

impl ClientTlsPolicy {
    /// The policy's name.
    pub fn as_str(self) -> &'static str {
        match self {
            ClientTlsPolicy::External => "tls.external",
        }
    }
}

/// `tls.external` key exchange preference: hybrid first, then the classical groups an external server may offer.
const EXTERNAL_KX_GROUPS: &[&'static dyn SupportedKxGroup] = &[
    aws_lc_rs::kx_group::X25519MLKEM768,
    aws_lc_rs::kx_group::X25519,
    aws_lc_rs::kx_group::SECP256R1,
];

/// The client configuration of `policy`, verifying servers against `roots` only.
///
/// - `builder_with_provider(aws-lc-rs)` (SEAM-01 INV-WS-52); TLS 1.3 only, because the workspace builds rustls without
///   `tls12` (the `tls.s3` row's note);
/// - no early data and no resumption, so nothing is sent before the handshake proves the server;
/// - ALPN `http/1.1`;
/// - the chain is verified against `roots` alone, never the OS trust store (SEAM-01 INV-WS-53); the server name the
///   caller connects with ([`crate::egress::ServerIdentity::server_name`]) is what the certificate must cover.
///
/// # Errors
/// [`TlsConfigError::Tls`] when `roots` is empty or holds a certificate that is not a usable anchor.
pub fn client_config(
    policy: ClientTlsPolicy,
    roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<rustls::ClientConfig, TlsConfigError> {
    let general = |what: &str| TlsConfigError::Tls(rustls::Error::General(what.to_owned()));
    match policy {
        ClientTlsPolicy::External => {
            let mut store = rustls::RootCertStore::empty();
            for r in roots {
                store.add(r.clone()).map_err(|_| {
                    general("tls.external: a trust anchor is not a usable certificate")
                })?;
            }
            // SEAM-01 INV-WS-53: no OS store and no empty store: an anchor must be named explicitly
            if store.is_empty() {
                return Err(general("tls.external: no trust anchor"));
            }
            let mut cfg =
                rustls::ClientConfig::builder_with_provider(Arc::new(provider(EXTERNAL_KX_GROUPS)))
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .map_err(TlsConfigError::Tls)?
                    .with_root_certificates(store)
                    .with_no_client_auth();
            // SEAM-12 INV-NET-06: no 0-RTT on any nv-stx TLS, client side included
            cfg.enable_early_data = false;
            cfg.resumption = rustls::client::Resumption::disabled();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Ok(cfg)
        }
    }
}

/// The client half of `tls.service` (`svc-mtls-v1`, §3.6), for an nv-stx service dialling another's service listener
/// (E-07: nv-stx-lb to `storage.rpc`; S5.6-3a):
///
/// * `builder_with_provider(aws-lc-rs)`; TLS 1.3 only; groups [`SERVICE_KX_GROUPS`]; ALPN `alpn` (the listener's
///   protocol, for example `nvrpc/1`);
/// * the server is judged by `server` alone (SEAM-13's svc check: chain to the bundle, the svc identity and role),
///   never by a DNS name or the OS store; the client presents the certificate `client` resolves (its admitted svc leaf);
/// * no early data and no resumption (SEAM-12 INV-NET-06), no key log.
///
/// # Errors
/// [`TlsConfigError::Tls`] for an empty `alpn` or a configuration rustls refuses.
pub fn service_client_config(
    server: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    client: Arc<dyn rustls::client::ResolvesClientCert>,
    alpn: &'static [&'static [u8]],
) -> Result<rustls::ClientConfig, TlsConfigError> {
    if alpn.is_empty() {
        return Err(TlsConfigError::Tls(rustls::Error::General(
            "tls.service needs the listener's ALPN".into(),
        )));
    }
    let mut cfg =
        rustls::ClientConfig::builder_with_provider(Arc::new(provider(SERVICE_KX_GROUPS)))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(TlsConfigError::Tls)?
            .dangerous()
            .with_custom_certificate_verifier(server)
            .with_client_cert_resolver(client);
    // SEAM-12 INV-NET-06: no 0-RTT on any nv-stx TLS, client side included
    cfg.enable_early_data = false;
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    cfg.key_log = Arc::new(NoKeyLog);
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::SignatureScheme;
    use rustls::sign::{Signer, SigningKey};

    #[derive(Debug)]
    struct NoKey;
    impl SigningKey for NoKey {
        fn choose_scheme(&self, _offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
            None
        }
        fn algorithm(&self) -> rustls::SignatureAlgorithm {
            rustls::SignatureAlgorithm::ECDSA
        }
    }

    fn ck() -> Arc<CertifiedKey> {
        Arc::new(CertifiedKey::new(Vec::new(), Arc::new(NoKey)))
    }

    #[derive(Debug)]
    struct One(Option<Arc<CertifiedKey>>);
    impl NodeCertSource for One {
        fn current(&self) -> Option<Arc<CertifiedKey>> {
            self.0.clone()
        }
    }
    impl CertResolver for One {
        fn resolve(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
            (sni == "bucket.s3.example")
                .then(|| self.0.clone())
                .flatten()
        }
    }

    /// A resolver that answers every name, even the empty one: only `endpoint_cert` can refuse a missing SNI.
    #[derive(Debug)]
    struct Any;
    impl CertResolver for Any {
        fn resolve(&self, _sni: &str) -> Option<Arc<CertifiedKey>> {
            Some(ck())
        }
    }

    fn groups(cfg: &ServerConfig) -> Vec<rustls::NamedGroup> {
        cfg.crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect()
    }

    /// CT-NET-47 (unit part): the tls.mgmt server configuration carries the §3.6 row and the owner's no-resumption
    /// ruling.
    #[test]
    fn ct_net_47_mgmt_server_config_matches_the_tls_mgmt_row() {
        let cfg = server_config(
            TlsPolicyId::Mgmt,
            ServerIdentity::Node(Arc::new(One(Some(ck())))),
        )
        .unwrap();
        assert_eq!(cfg.max_early_data_size, 0, "INV-NET-06");
        assert_eq!(cfg.send_tls13_tickets, 0, "no tickets");
        assert!(!cfg.ticketer.enabled(), "no stateless tickets");
        assert_eq!(cfg.alpn_protocols, [b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert_eq!(
            groups(&cfg),
            [
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::X25519,
                rustls::NamedGroup::secp256r1
            ]
        );
        // TLS 1.3 only is proven by handshake (CT-NET-47 in nv-stx-identity's ct_id_63_mgmt_tls.rs): rustls keeps
        // `versions` private, and the workspace builds rustls without `tls12`.
    }

    /// CT-NET-13 (unit part): the tls.s3 configuration carries the §3.6 row: no early data, tickets from its own 1 h
    /// rotator (advertised lifetime 2 × 3600 s), no session cache, ALPN `http/1.1` only, hybrid-first groups.
    #[test]
    fn ct_net_13_s3_server_config_matches_the_tls_s3_row() {
        let cfg = server_config(TlsPolicyId::S3, ServerIdentity::Endpoints(Arc::new(Any))).unwrap();
        assert_eq!(cfg.max_early_data_size, 0, "INV-NET-06");
        assert!(cfg.send_tls13_tickets > 0, "resumption allowed");
        assert!(cfg.ticketer.enabled(), "stateless tickets");
        assert_eq!(
            cfg.ticketer.lifetime(),
            7200,
            "1 h rotation, accepted for two periods"
        );
        assert!(!cfg.session_storage.can_cache(), "no stateful cache");
        assert_eq!(cfg.alpn_protocols, [b"http/1.1".to_vec()]);
        assert_eq!(
            groups(&cfg),
            [
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::X25519,
                rustls::NamedGroup::secp256r1
            ]
        );
    }

    /// CT-NET-14 (unit part), INV-NET-17: a tls.s3 ticket key opens its tickets up to two rotation periods after it was
    /// made and never later, however long the configuration sat idle (the outer rotator rolls only on use, so its
    /// `previous` key alone would not bound the age). PRESERVE: at 1 h and exactly 2 h the ticket opens. DENY: one
    /// second past 2 h it does not, and a key with no time limit (the inner aws-lc-rs ticketer) still would.
    #[test]
    fn ct_net_14_s3_ticket_key_refuses_tickets_older_than_two_periods() {
        let born = Instant::now();
        let key = TicketKey {
            inner: aws_lc_rs::Ticketer::new().unwrap(),
            born,
        };
        let ticket = key.encrypt(b"session state").unwrap();
        let at = |s: u64| born.checked_add(Duration::from_secs(s)).unwrap();
        assert_eq!(
            key.decrypt_at(&ticket, at(3600)).as_deref(),
            Some(&b"session state"[..])
        );
        assert!(key.decrypt_at(&ticket, at(7200)).is_some(), "the 2 h edge");
        assert!(key.decrypt_at(&ticket, at(7201)).is_none(), "past 2 h");
        assert!(
            key.inner.decrypt(&ticket).is_some(),
            "the inner ticketer has no age limit of its own"
        );
        assert_eq!(S3_TICKET_KEY_MAX_AGE, Duration::from_secs(7200));
        // The generator's keys carry the guard.
        let fresh = s3_ticket_key().unwrap();
        let t = fresh.encrypt(b"x").unwrap();
        assert_eq!(fresh.decrypt(&t).as_deref(), Some(&b"x"[..]));
    }

    /// DENY: each policy refuses the other identity shape, and every unimplemented policy refuses rather than weakens.
    /// PRESERVE: tls.mgmt with Node and tls.s3 with Endpoints build.
    #[test]
    fn ct_net_47_unimplemented_policies_and_wrong_identity_are_refused() {
        let ep = ServerIdentity::Endpoints(Arc::new(One(Some(ck()))));
        let node = ServerIdentity::Node(Arc::new(One(Some(ck()))));
        assert!(matches!(
            server_config(TlsPolicyId::Mgmt, ep.clone()),
            Err(TlsConfigError::IdentityMismatch(TlsPolicyId::Mgmt))
        ));
        assert!(matches!(
            server_config(TlsPolicyId::S3, node.clone()),
            Err(TlsConfigError::IdentityMismatch(TlsPolicyId::S3))
        ));
        assert!(server_config(TlsPolicyId::Mgmt, node.clone()).is_ok());
        assert!(server_config(TlsPolicyId::S3, ep.clone()).is_ok());
        // tls.console is built (WP-D0-10 slice 1) and refuses the endpoint shape, like tls.mgmt
        assert!(matches!(
            server_config(TlsPolicyId::Console, ep.clone()),
            Err(TlsConfigError::IdentityMismatch(TlsPolicyId::Console))
        ));
        assert!(server_config(TlsPolicyId::Console, node.clone()).is_ok());
        for p in [TlsPolicyId::Service, TlsPolicyId::Kms, TlsPolicyId::Quic] {
            for id in [ep.clone(), node.clone()] {
                assert!(matches!(
                    server_config(p, id),
                    Err(TlsConfigError::PolicyNotImplemented(q)) if q == p
                ));
            }
        }
    }

    /// CT-NET-13 (unit part, `console.api`): the tls.console configuration carries the §3.6 row: no early data, ALPN
    /// `h2`/`http/1.1` required, hybrid-first groups, resumption from an in-memory cache of this configuration only (no
    /// stateless tickets). DENY: a ClientHello offering no or an unknown ALPN, and an empty
    /// source, get no certificate. PRESERVE: `http/1.1` or `h2` gets the console's one certificate, with no SNI.
    #[test]
    fn ct_net_13_console_server_config_matches_the_tls_console_row() {
        let src = Arc::new(One(Some(ck())));
        let cfg = server_config(TlsPolicyId::Console, ServerIdentity::Node(src.clone())).unwrap();
        assert_eq!(cfg.max_early_data_size, 0, "INV-NET-06");
        assert_eq!(cfg.alpn_protocols, [b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert_eq!(
            groups(&cfg),
            [
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::X25519,
                rustls::NamedGroup::secp256r1
            ]
        );
        assert!(!cfg.ticketer.enabled(), "no stateless tickets");
        assert!(
            cfg.session_storage.can_cache(),
            "resumption allowed, in memory"
        );
        assert!(cfg.send_tls13_tickets > 0);
        // no client certificate and TLS 1.3 only are proven by handshake in nv-stx-console's loopback tests (rustls
        // keeps the verifier and `versions` private)
        assert!(node_cert(&[b"http/1.1"], &CONSOLE_ALPN, src.as_ref()).is_some());
        assert!(node_cert(&[b"h2"], &CONSOLE_ALPN, src.as_ref()).is_some());
        assert!(node_cert(&[], &CONSOLE_ALPN, src.as_ref()).is_none());
        assert!(node_cert(&[b"nvrpc/1"], &CONSOLE_ALPN, src.as_ref()).is_none());
        assert!(node_cert(&[b"h2"], &CONSOLE_ALPN, &One(None)).is_none());
        assert_eq!(TlsPolicyId::Console.to_string(), "tls.console");
    }

    /// CT-NET-30 (unit part): INV-NET-25 for endpoint listeners at the certificate-selection point, with a resolver
    /// that would answer any name; and the node rules.
    #[test]
    fn ct_net_30_sni_and_alpn_selection_both_halves() {
        let src = One(Some(ck()));
        // Endpoints: DENY without SNI, even when the resolver answers every name (also the empty one).
        assert!(endpoint_cert(None, &Any).is_none());
        // DENY an unknown alias; PRESERVE the known alias.
        assert!(endpoint_cert(Some("other.s3.example"), &src).is_none());
        assert!(endpoint_cert(Some("bucket.s3.example"), &src).is_some());
        assert!(
            endpoint_cert(Some(""), &Any).is_some(),
            "the guard is the SNI, not the text"
        );
        // Node: PRESERVE with a supported ALPN (SNI plays no part); DENY with no or an unsupported ALPN, and for an
        // empty source.
        assert!(node_cert(&[b"h2"], &MGMT_ALPN, &src).is_some());
        assert!(node_cert(&[b"http/1.1"], &MGMT_ALPN, &src).is_some());
        assert!(node_cert(&[], &MGMT_ALPN, &src).is_none());
        assert!(node_cert(&[b"h3"], &MGMT_ALPN, &src).is_none());
        assert!(node_cert(&[b"h2"], &MGMT_ALPN, &One(None)).is_none());
        assert_eq!(TlsPolicyId::Mgmt.to_string(), "tls.mgmt");
        assert_eq!(TlsPolicyId::S3.to_string(), "tls.s3");
    }

    /// A client verifier stub: refuses every certificate; `mandatory` is its `client_auth_mandatory`.
    #[derive(Debug)]
    struct StubClients {
        mandatory: bool,
    }
    impl ClientCertVerifier for StubClients {
        fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
            &[]
        }
        fn client_auth_mandatory(&self) -> bool {
            self.mandatory
        }
        fn verify_client_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
            Err(rustls::Error::General("stub".into()))
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("stub".into()))
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("stub".into()))
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ECDSA_NISTP256_SHA256]
        }
    }

    /// CT-NET-47 (unit part): the `tls.mgmt` builder with the SEAM-13 §3.13.1 service-client sub-profile keeps the
    /// row (no early data, no tickets, no stateless tickets, no session cache, the mgmt ALPN and groups) and takes an
    /// optional client certificate. DENY: a mandatory verifier (administrators connect without a certificate) and the
    /// endpoint shape. PRESERVE: the plain `server_config(tls.mgmt)` still builds.
    #[test]
    fn ct_net_47_mgmt_server_config_with_optional_service_clients() {
        let node = || ServerIdentity::Node(Arc::new(One(Some(ck()))));
        let cfg = mgmt_server_config(node(), Arc::new(StubClients { mandatory: false })).unwrap();
        assert_eq!(cfg.max_early_data_size, 0, "INV-NET-06");
        assert_eq!(cfg.send_tls13_tickets, 0, "no tickets");
        assert!(!cfg.ticketer.enabled(), "no stateless tickets");
        assert!(!cfg.session_storage.can_cache(), "no stateful cache");
        assert_eq!(cfg.alpn_protocols, [b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert_eq!(
            groups(&cfg),
            [
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::X25519,
                rustls::NamedGroup::secp256r1
            ]
        );
        assert!(matches!(
            mgmt_server_config(node(), Arc::new(StubClients { mandatory: true })),
            Err(TlsConfigError::Tls(_))
        ));
        assert!(matches!(
            mgmt_server_config(
                ServerIdentity::Endpoints(Arc::new(Any)),
                Arc::new(StubClients { mandatory: false })
            ),
            Err(TlsConfigError::IdentityMismatch(TlsPolicyId::Mgmt))
        ));
        assert!(server_config(TlsPolicyId::Mgmt, node()).is_ok());
    }

    static NVID: [&[u8]; 1] = [b"nvid/1"];

    /// The tls.service builder (SEAM-12 §3.6 row, first listener `verifier.api`): ALLOW a node identity with a
    /// mandatory client verifier; DENY the endpoint shape, an optional client certificate and an empty ALPN.
    #[test]
    fn tls_service_config_matches_the_row_and_requires_a_client_certificate() {
        let node = || ServerIdentity::Node(Arc::new(One(Some(ck()))));
        let cfg = service_server_config(node(), Arc::new(StubClients { mandatory: true }), &NVID)
            .unwrap();
        assert_eq!(cfg.max_early_data_size, 0, "INV-NET-06");
        assert_eq!(cfg.send_tls13_tickets, 0);
        assert_eq!(cfg.alpn_protocols, [b"nvid/1".to_vec()]);
        assert_eq!(
            groups(&cfg),
            [
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::X25519
            ]
        );
        assert!(matches!(
            service_server_config(
                ServerIdentity::Endpoints(Arc::new(Any)),
                Arc::new(StubClients { mandatory: true }),
                &NVID
            ),
            Err(TlsConfigError::IdentityMismatch(TlsPolicyId::Service))
        ));
        assert!(matches!(
            service_server_config(node(), Arc::new(StubClients { mandatory: false }), &NVID),
            Err(TlsConfigError::Tls(_))
        ));
        assert!(matches!(
            service_server_config(node(), Arc::new(StubClients { mandatory: true }), &[]),
            Err(TlsConfigError::Tls(_))
        ));
        // ALPN is required: no certificate for a ClientHello without nvid/1.
        assert!(node_cert(&[b"h2"], &NVID, &One(Some(ck()))).is_none());
        assert!(node_cert(&[b"nvid/1"], &NVID, &One(Some(ck()))).is_some());
    }
}
