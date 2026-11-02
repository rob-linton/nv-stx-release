//! Listener TLS policy and `rustls::ServerConfig` builders (SEAM-12 §3.6, §3.19 `src/tls.rs`).
//!
//! This slice implements `tls.mgmt` (`agent.mgmt`, SEAM-13 `mgmt-tls-v1`) for WP-D0-05 S4. Every other policy returns
//! [`NetError::PolicyNotImplemented`], never a weaker configuration.
//!
//! Server identity has two shapes (SEAM-12 owner ruling, 3 November 2026):
//! * [`ServerIdentity::Endpoints`]: an endpoint-bearing listener (`lb.s3`). It selects the certificate by SNI, and a
//!   ClientHello without SNI, or with an unknown one, fails (INV-NET-25: no default certificate, no default namespace).
//! * [`ServerIdentity::Node`]: a listener with exactly one node identity (`agent.mgmt`). It serves that identity with
//!   or without SNI, because pinned clients connect by IP address. It never selects by SNI, and fails the handshake
//!   when the source has no certificate.
//!
//! Certificates come from SEAM-13 (`nv_stx_identity::tls::mgmt::mgmt_certified_key`) as `rustls::sign::CertifiedKey`.
//! This crate never depends on `nv-stx-identity`.

use core::fmt;
use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{NoKeyLog, ServerConfig};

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

/// The `tls.mgmt` ALPN tokens, in server preference order (§3.6 ALPN registry: management `h2`, `http/1.1`).
pub const MGMT_ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// The one certificate of a node-identity listener (for `agent.mgmt`, the SEAM-13 `mgmt` chain). `None` means the
/// listener has no usable identity now; the handshake then fails.
pub trait NodeCertSource: Send + Sync + fmt::Debug {
    /// The current certificate and its signing key.
    fn current(&self) -> Option<Arc<CertifiedKey>>;
}

/// The certificates of an endpoint-bearing listener, selected by SNI (SEAM-12 §3.19, SEAM-13 implements it). `None`
/// for an unknown SNI: the handshake then fails, with no default certificate.
///
/// Interim signature: the `(ListenerId, AliasName)` key and the `EndpointId` of §3.19 arrive with `registry.rs` and
/// `endpoint.rs`; until then the alias is the SNI text.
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

/// Why a server configuration could not be built.
#[derive(Debug)]
#[non_exhaustive]
pub enum NetError {
    /// This crate does not build the policy yet. Nothing weaker is offered in its place.
    PolicyNotImplemented(TlsPolicyId),
    /// The identity shape does not fit the policy (`tls.mgmt` takes [`ServerIdentity::Node`] only).
    IdentityMismatch(TlsPolicyId),
    /// rustls refused the configuration.
    Tls(rustls::Error),
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetError::PolicyNotImplemented(p) => write!(f, "TLS policy {p} is not implemented"),
            NetError::IdentityMismatch(p) => {
                write!(f, "TLS policy {p} does not take this server identity")
            }
            NetError::Tls(e) => write!(f, "TLS configuration rejected: {e}"),
        }
    }
}

impl std::error::Error for NetError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            NetError::Tls(e) => Some(e),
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
    // SEAM-12 §3.6 ALPN rule: with the pinned rustls 0.23.46 a missing ALPN cannot be refused by configuration, so the
    // certificate is withheld and the handshake fails (alert `handshake_failure`, not `no_application_protocol`).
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

fn mgmt_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: MGMT_KX_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    }
}

/// The `rustls::ServerConfig` of a listener under `policy` (SEAM-12 §3.6, §3.19).
///
/// `tls.mgmt` (with [`ServerIdentity::Node`]):
/// * TLS 1.3 only; groups [`MGMT_KX_GROUPS`]; ALPN [`MGMT_ALPN`], required;
/// * no early data (`max_early_data_size = 0`, INV-NET-06);
/// * no resumption: no tickets and no session cache (owner ruling, 3 November 2026: management traffic gains nothing,
///   and a ticket would outlive a revocation);
/// * no client certificate (human callers use sessions; the SEAM-13 §3.13.1 service-client sub-profile comes with the
///   `agent.mgmt` listener);
/// * no key log.
///
/// # Errors
/// [`NetError::PolicyNotImplemented`] for every other policy, [`NetError::IdentityMismatch`] for `tls.mgmt` with
/// [`ServerIdentity::Endpoints`], [`NetError::Tls`] if rustls refuses the configuration.
pub fn server_config(
    policy: TlsPolicyId,
    identity: ServerIdentity,
) -> Result<ServerConfig, NetError> {
    match policy {
        TlsPolicyId::Mgmt => {
            let ServerIdentity::Node(source) = identity else {
                return Err(NetError::IdentityMismatch(policy));
            };
            let mut cfg = ServerConfig::builder_with_provider(Arc::new(mgmt_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(NetError::Tls)?
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(NodeIdentity {
                    source,
                    alpn: &MGMT_ALPN,
                }));
            cfg.alpn_protocols = MGMT_ALPN.iter().map(|p| p.to_vec()).collect();
            // SEAM-12 INV-NET-06: 0-RTT is refused on every listener.
            cfg.max_early_data_size = 0;
            // tls.mgmt has no resumption: no TLS 1.3 tickets and no stateful session cache.
            cfg.send_tls13_tickets = 0;
            cfg.session_storage = Arc::new(NoServerSessionStorage {});
            cfg.key_log = Arc::new(NoKeyLog);
            Ok(cfg)
        }
        // A later policy reports unsupported, never a weaker profile.
        TlsPolicyId::S3
        | TlsPolicyId::Console
        | TlsPolicyId::Service
        | TlsPolicyId::Kms
        | TlsPolicyId::Quic => Err(NetError::PolicyNotImplemented(policy)),
    }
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

    /// The tls.mgmt server configuration carries the §3.6 row and the owner's no-resumption ruling.
    #[test]
    fn ct_net_mgmt_server_config_matches_the_tls_mgmt_row() {
        let cfg = server_config(
            TlsPolicyId::Mgmt,
            ServerIdentity::Node(Arc::new(One(Some(ck())))),
        )
        .unwrap();
        assert_eq!(cfg.max_early_data_size, 0, "INV-NET-06");
        assert_eq!(cfg.send_tls13_tickets, 0, "no tickets");
        assert!(!cfg.ticketer.enabled(), "no stateless tickets");
        assert_eq!(cfg.alpn_protocols, [b"h2".to_vec(), b"http/1.1".to_vec()]);
        let groups: Vec<_> = cfg
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(
            groups,
            [
                rustls::NamedGroup::X25519MLKEM768,
                rustls::NamedGroup::X25519,
                rustls::NamedGroup::secp256r1
            ]
        );
        // TLS 1.3 only is proven by handshake in nv-stx-identity's CT-ID-63 (rustls keeps `versions` private, and the
        // workspace builds rustls without `tls12`).
    }

    /// DENY: tls.mgmt refuses an endpoint identity, and every unimplemented policy refuses rather than weakens.
    #[test]
    fn ct_net_unimplemented_policies_and_wrong_identity_are_refused() {
        let ep = ServerIdentity::Endpoints(Arc::new(One(Some(ck()))));
        assert!(matches!(
            server_config(TlsPolicyId::Mgmt, ep.clone()),
            Err(NetError::IdentityMismatch(TlsPolicyId::Mgmt))
        ));
        for p in [
            TlsPolicyId::S3,
            TlsPolicyId::Console,
            TlsPolicyId::Service,
            TlsPolicyId::Kms,
            TlsPolicyId::Quic,
        ] {
            assert!(matches!(
                server_config(p, ep.clone()),
                Err(NetError::PolicyNotImplemented(q)) if q == p
            ));
        }
    }

    /// INV-NET-25 for endpoint listeners, and the node rules, at the certificate-selection point.
    #[test]
    fn ct_net_sni_and_alpn_selection_both_halves() {
        let src = One(Some(ck()));
        // Endpoints: DENY without SNI and for an unknown alias; PRESERVE the known alias.
        assert!(endpoint_cert(None, &src).is_none());
        assert!(endpoint_cert(Some("other.s3.example"), &src).is_none());
        assert!(endpoint_cert(Some("bucket.s3.example"), &src).is_some());
        // Node: PRESERVE with a supported ALPN (SNI plays no part); DENY with no or an unsupported ALPN, and for an
        // empty source.
        assert!(node_cert(&[b"h2"], &MGMT_ALPN, &src).is_some());
        assert!(node_cert(&[b"http/1.1"], &MGMT_ALPN, &src).is_some());
        assert!(node_cert(&[], &MGMT_ALPN, &src).is_none());
        assert!(node_cert(&[b"h3"], &MGMT_ALPN, &src).is_none());
        assert!(node_cert(&[b"h2"], &MGMT_ALPN, &One(None)).is_none());
        assert_eq!(TlsPolicyId::Mgmt.to_string(), "tls.mgmt");
    }
}
