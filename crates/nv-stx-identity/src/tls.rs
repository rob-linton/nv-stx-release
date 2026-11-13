//! TLS profile builders, verifiers and negotiated-security reporting (SEAM-13 §3.2 `src/tls.rs`, §3.13).
//!
//! This first slice implements the `kms-mtls-v1` profile used by the `hybrid-kms@1` transport
//! (SEAM-13 §3.13, SEAM-15 §3.12.2; WP-M0-10 task 1):
//!
//! * TLS 1.3 only, key exchange exactly `X25519MLKEM768`, cipher suite exactly
//!   `TLS_AES_256_GCM_SHA384`, mutual TLS, ECDSA P-256/P-384 certificate signatures (M1);
//! * no 0-RTT, no session tickets or server session cache, no key log;
//! * a post-handshake check ([`verify_negotiated`]) that both sides run before the first
//!   application frame; a mismatch is `ID_PROFILE_DOWNGRADE` (SEAM-13 §3.15 check 9).
//!
//! With the non-default feature `mgmt-report` (test tooling only: the CT-ID-27 harness; no product package may enable
//! it, `cargo xtask check-layers`), [`verify_negotiated`] also reports sessions of `mgmt-tls-v1`, whose key exchange is
//! "hybrid preferred, classical permitted, negotiated group reported" (§3.13; groups [`mgmt::MGMT_KX_GROUPS`]): a
//! classical group there is accepted and reported with `pq_key_establishment = false` (SEAM-13 INV-ID-29, CT-ID-27),
//! never as a pass of a profile that requires hybrid.
//!
//! All cryptography comes from `aws-lc-rs` through the `rustls` aws-lc-rs provider; no nv-stx code
//! uses `ring` (operator ruling, 1 November 2026; deny.toml wrappers).

use core::fmt;
use std::sync::Arc;

use rustls::client::{Resumption, WebPkiServerVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::{
    CipherSuite, ClientConfig, CommonState, HandshakeKind, NamedGroup, NoKeyLog, ProtocolVersion,
    RootCertStore, ServerConfig, SignatureScheme,
};

pub mod console;
mod kms_uri;
pub mod mgmt;
pub mod verifier_api;

/// Certificate-signature verification algorithms of the KMS profile at M1: ECDSA P-256 leaves and
/// P-384 CAs (SEAM-13 §3.13 "Certificate signatures"). Nothing else is accepted, in the chain or in
/// TLS 1.3 `CertificateVerify`.
static KMS_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        webpki::aws_lc_rs::ECDSA_P256_SHA256,
        webpki::aws_lc_rs::ECDSA_P384_SHA384,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[webpki::aws_lc_rs::ECDSA_P384_SHA384],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[webpki::aws_lc_rs::ECDSA_P256_SHA256],
        ),
    ],
};

/// An nv-stx TLS profile (SEAM-13 §3.13) whose negotiated security [`verify_negotiated`] checks and reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TlsProfile {
    /// `kms-mtls-v1`: lb/storage ⇄ nv-stx-kms clients and KMS peers under `hybrid-kms@1`.
    KmsMtlsV1,
    /// `mgmt-tls-v1` REPORTING ONLY, TEST TOOLING: the built-in management host's key exchange (`agent.mgmt`,
    /// [`mgmt`]), TLS 1.3 only, "hybrid preferred, classical permitted, negotiated group reported" over
    /// [`mgmt::MGMT_KX_GROUPS`] (§3.13, OD-ID-04). It exists so the CT-ID-27 harness (`crypto-probe negotiated-report`
    /// and `tests/ct_hybrid_kms_tls.rs`) can report a classical session through [`verify_negotiated`]. Compiled only
    /// with the non-default feature `mgmt-report`, which no product package may enable (`cargo xtask check-layers`,
    /// `check_mgmt_report_confined`): no product binary can select it.
    #[cfg(feature = "mgmt-report")]
    MgmtTlsV1,
}

impl TlsProfile {
    /// The profile name (`TlsProfileId` text form).
    pub const fn name(self) -> &'static str {
        match self {
            TlsProfile::KmsMtlsV1 => "kms-mtls-v1",
            #[cfg(feature = "mgmt-report")]
            TlsProfile::MgmtTlsV1 => "mgmt-tls-v1",
        }
    }

    /// The negotiated values this profile requires exactly, or `None` for a profile that permits classical key
    /// exchange and reports the group it got (`mgmt-tls-v1`, feature `mgmt-report` only).
    pub const fn required(self) -> Option<RequiredNegotiation> {
        match self {
            TlsProfile::KmsMtlsV1 => Some(RequiredNegotiation {
                tls_version: ProtocolVersion::TLSv1_3,
                kx_group: NamedGroup::X25519MLKEM768,
                cipher_suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
            }),
            #[cfg(feature = "mgmt-report")]
            TlsProfile::MgmtTlsV1 => None,
        }
    }

    /// Whether a session of this profile may have negotiated `version` and `group`: the exact required pair, or, for
    /// a profile with no required negotiation, TLS 1.3 and one of the profile's own groups (every TLS 1.3 suite is an
    /// AEAD suite, so the suite is reported, not narrowed).
    fn permits(self, version: ProtocolVersion, suite: CipherSuite, group: NamedGroup) -> bool {
        match self.required() {
            Some(r) => version == r.tls_version && suite == r.cipher_suite && group == r.kx_group,
            None => {
                version == ProtocolVersion::TLSv1_3
                    && mgmt::MGMT_KX_GROUPS.iter().any(|g| g.name() == group)
            }
        }
    }
}

/// The exact negotiated values a profile requires (checked after the handshake).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequiredNegotiation {
    /// Protocol version.
    pub tls_version: ProtocolVersion,
    /// Key-exchange group.
    pub kx_group: NamedGroup,
    /// Cipher suite.
    pub cipher_suite: CipherSuite,
}

/// The `rustls` crypto provider of `kms-mtls-v1`: the aws-lc-rs provider restricted to exactly one
/// group, one suite and the M1 ECDSA signature algorithms.
///
/// `prefer-post-quantum` is not enough (SEAM-15 §3.12.2): the default provider also offers
/// classical groups, so the lists are replaced, not reordered.
pub fn kms_crypto_provider() -> CryptoProvider {
    // SEAM-15 INV-KEY-15: groups exactly X25519MLKEM768, suite exactly TLS_AES_256_GCM_SHA384.
    CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        signature_verification_algorithms: KMS_SIG_ALGS,
        ..aws_lc_rs::default_provider()
    }
}

/// Server configuration of `kms-mtls-v1` (the KMS side of `kms.client` / `kms.local`).
///
/// * TLS 1.3 only (SEAM-13 INV-ID-30);
/// * client certificates are **required** and verified against `client_roots` with the same
///   restricted algorithms;
/// * no early data (`max_early_data_size = 0`, SEAM-13 INV-ID-21), no session tickets and no
///   session cache, so every connection runs a fresh hybrid key exchange (SEAM-22 OD-KMS-13 (a));
/// * no key log.
pub fn kms_server_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    client_roots: Arc<RootCertStore>,
) -> Result<ServerConfig, TlsConfigError> {
    let provider = Arc::new(kms_crypto_provider());
    // SEAM-13 INV-ID-30: mutual TLS; an unauthenticated or untrusted client is rejected.
    let verifier = WebPkiClientVerifier::builder_with_provider(client_roots, Arc::clone(&provider))
        .build()
        .map_err(TlsConfigError::Verifier)?;
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsConfigError::Rustls)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(TlsConfigError::Rustls)?;
    // SEAM-13 INV-ID-21: 0-RTT is refused.
    cfg.max_early_data_size = 0;
    // SEAM-15 INV-KEY-16: no tickets and no stateful resumption; every session is a fresh hybrid exchange.
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.key_log = Arc::new(NoKeyLog);
    Ok(cfg)
}

/// Client configuration of `kms-mtls-v1` (lb/storage → nv-stx-kms).
///
/// * TLS 1.3 only, the server chain verified against `server_roots` with the restricted
///   algorithms;
/// * the client presents `chain`/`key` (mutual TLS);
/// * early data off and resumption disabled: the pinned `rustls` cannot assert that a resumed
///   handshake carries a fresh hybrid key share, so resumption is not used (SEAM-15 §3.12.2
///   "if the pinned library cannot assert this, resumption is disabled");
/// * no key log.
pub fn kms_client_config(
    server_roots: Arc<RootCertStore>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, TlsConfigError> {
    let provider = Arc::new(kms_crypto_provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(server_roots, Arc::clone(&provider))
        .build()
        .map_err(TlsConfigError::Verifier)?;
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsConfigError::Rustls)?
        .with_webpki_verifier(verifier)
        .with_client_auth_cert(chain, key)
        .map_err(TlsConfigError::Rustls)?;
    // SEAM-13 INV-ID-21: the client never sends early data.
    cfg.enable_early_data = false;
    // SEAM-15 INV-KEY-16: no resumption without an asserted fresh hybrid exchange.
    cfg.resumption = Resumption::disabled();
    cfg.key_log = Arc::new(NoKeyLog);
    Ok(cfg)
}

/// Client configuration of `kms-mtls-v1` that authenticates nv-stx-kms by its SEAM-13 §3.12 identity URI under one
/// pinned root, not by DNS name (SEAM-15 §3.12.2 "Server authentication": role `kms`, chained to the pinned KMS trust
/// anchor). The colocated development KMS presents a development-root leaf whose only SAN is
/// `nvstx://<dev-domain>/<cluster>/node/<node>/role/kms` (`cert::dev_root::dev_svc_uri`), which the DNS-name check of
/// [`kms_client_config`] refuses for `kms.local`.
///
/// * The server chain must verify to exactly `pinned_root` (the one trust anchor, for example the development root's
///   `DevRoot::certificate()`), for serverAuth, at the handshake time, with the KMS profile's signature algorithms.
/// * The leaf must carry exactly one SAN URI, equal byte for byte to `expected_uri` (built by the caller, for example
///   with `dev_svc_uri(trust_domain, node, ServiceRole::Kms)`). The `ServerName` dialled is not compared, and a DNS
///   SAN is never enough.
/// * Everything else is [`kms_client_config`]'s: TLS 1.3 only on [`kms_crypto_provider`], the client presents
///   `chain`/`key`, no early data, resumption disabled, no key log.
///
/// # Errors
/// * [`TlsConfigError::Identity`]: `pinned_root` is not a usable trust anchor (`ID_CERT_CHAIN_INVALID`),
///   `expected_uri` is not a §3.12 identity URI (`ID_TRUST_DOMAIN_MISMATCH`) or names a role other than `kms`
///   (`ID_ROLE_MISMATCH`);
/// * [`TlsConfigError::Rustls`]: rustls refuses the client certificate or key.
pub fn kms_client_config_pinned_uri(
    pinned_root: CertificateDer<'static>,
    expected_uri: &str,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, TlsConfigError> {
    let cfg = kms_pinned_uri_builder(&pinned_root, expected_uri)?
        .with_client_auth_cert(chain, key)
        .map_err(TlsConfigError::Rustls)?;
    Ok(kms_pinned_uri_finish(cfg))
}

/// [`kms_client_config_pinned_uri`] with the client key behind its signer: `client` is the chain and the signer the
/// client presents, for example a service's `svc` leaf with [`mgmt::KeyStoreTlsKey`] over its role key store, so every
/// handshake signature is the store's and the private key never leaves it (SEAM-13 INV-ID-14). Everything else is
/// [`kms_client_config_pinned_uri`]'s.
///
/// # Errors
/// As [`kms_client_config_pinned_uri`]; [`TlsConfigError::Rustls`] also when the leaf's public key is not the signer's,
/// so a mismatched chain fails here, never in a handshake.
pub fn kms_client_config_pinned_uri_signed(
    pinned_root: CertificateDer<'static>,
    expected_uri: &str,
    client: rustls::sign::CertifiedKey,
) -> Result<ClientConfig, TlsConfigError> {
    // SEAM-13 INV-ID-14: the leaf must carry the signer's public key, or the chain belongs to another key
    client.keys_match().map_err(TlsConfigError::Rustls)?;
    let cfg = kms_pinned_uri_builder(&pinned_root, expected_uri)?
        .with_client_cert_resolver(Arc::new(KmsClientCert(Arc::new(client))));
    Ok(kms_pinned_uri_finish(cfg))
}

/// The pinned-URI `kms-mtls-v1` client builder up to the client certificate.
fn kms_pinned_uri_builder(
    pinned_root: &CertificateDer<'static>,
    expected_uri: &str,
) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>, TlsConfigError> {
    let verifier = kms_uri::KmsUriVerifier::new(pinned_root, expected_uri)
        .map_err(TlsConfigError::Identity)?;
    Ok(
        ClientConfig::builder_with_provider(Arc::new(kms_crypto_provider()))
            // SEAM-13 INV-ID-30: TLS 1.3 only.
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(TlsConfigError::Rustls)?
            // The custom verifier replaces the DNS-name check with the pinned root and the identity URI; verification
            // is not disabled (SEAM-13 INV-ID-30).
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier)),
    )
}

/// No early data, no resumption, no key log.
fn kms_pinned_uri_finish(mut cfg: ClientConfig) -> ClientConfig {
    // SEAM-13 INV-ID-21: the client never sends early data.
    cfg.enable_early_data = false;
    // SEAM-15 INV-KEY-16: no resumption without an asserted fresh hybrid exchange.
    cfg.resumption = Resumption::disabled();
    cfg.key_log = Arc::new(NoKeyLog);
    cfg
}

/// Always presents the caller's chain and signer; the signer chooses the scheme among the server's offer.
#[derive(Debug)]
struct KmsClientCert(Arc<rustls::sign::CertifiedKey>);

impl rustls::client::ResolvesClientCert for KmsClientCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// What a session actually negotiated (SEAM-13 §3.13 `NegotiatedSecurity`), reported in
/// `AuthenticatedPeer`, management status and telemetry. Key establishment and peer
/// authentication are reported separately (SEAM-13 INV-ID-29).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedSecurity {
    /// The profile the session was checked against.
    pub profile: TlsProfile,
    /// Negotiated protocol version code point.
    pub tls_version: u16,
    /// Negotiated cipher-suite code point.
    pub cipher_suite: u16,
    /// Negotiated key-exchange group code point.
    pub kx_group: u16,
    /// `true` only when the negotiated group is hybrid/PQ.
    pub pq_key_establishment: bool,
    /// The peer's certificate key algorithm, read from its leaf certificate.
    pub peer_auth_alg: PeerAuthAlg,
    /// `false` for every classical certificate chain (always `false` at M1).
    pub pq_peer_authentication: bool,
    /// Whether the session was resumed.
    pub resumed: bool,
}

/// The peer's certificate public-key algorithm (`SigAlgName`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PeerAuthAlg {
    /// ECDSA over NIST P-256.
    EcdsaP256,
    /// ECDSA over NIST P-384.
    EcdsaP384,
    /// Any other or unparsed key type.
    Unknown,
}

/// DER `SubjectPublicKeyInfo` prefix of an uncompressed ECDSA P-256 key: SEQUENCE(89) {
/// SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING(66) { 0x00, 0x04, … } }.
const SPKI_PREFIX_ECDSA_P256: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
    0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];
/// Total DER length of an uncompressed ECDSA P-256 SPKI.
const SPKI_LEN_ECDSA_P256: usize = 91;
/// DER `SubjectPublicKeyInfo` prefix of an uncompressed ECDSA P-384 key: SEQUENCE(118) {
/// SEQUENCE { id-ecPublicKey, secp384r1 }, BIT STRING(98) { 0x00, 0x04, … } }.
const SPKI_PREFIX_ECDSA_P384: &[u8] = &[
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00, 0x04,
];
/// Total DER length of an uncompressed ECDSA P-384 SPKI.
const SPKI_LEN_ECDSA_P384: usize = 120;

impl PeerAuthAlg {
    /// Text form (`SigAlgName`).
    pub const fn as_str(self) -> &'static str {
        match self {
            PeerAuthAlg::EcdsaP256 => "ecdsa-p256",
            PeerAuthAlg::EcdsaP384 => "ecdsa-p384",
            PeerAuthAlg::Unknown => "unknown",
        }
    }

    /// Classifies a DER `SubjectPublicKeyInfo` (outer SEQUENCE included) by exact prefix and
    /// length. Anything else is [`PeerAuthAlg::Unknown`]; there is no partial parse.
    pub fn from_spki(spki: &[u8]) -> PeerAuthAlg {
        if spki.len() == SPKI_LEN_ECDSA_P256 && spki.starts_with(SPKI_PREFIX_ECDSA_P256) {
            PeerAuthAlg::EcdsaP256
        } else if spki.len() == SPKI_LEN_ECDSA_P384 && spki.starts_with(SPKI_PREFIX_ECDSA_P384) {
            PeerAuthAlg::EcdsaP384
        } else {
            PeerAuthAlg::Unknown
        }
    }

    /// Classifies a peer's DER leaf certificate through `rustls-webpki` (no first-party ASN.1
    /// parser). An unparsable certificate is [`PeerAuthAlg::Unknown`].
    pub fn from_leaf_certificate(leaf: &CertificateDer<'_>) -> PeerAuthAlg {
        match webpki::EndEntityCert::try_from(leaf) {
            Ok(cert) => PeerAuthAlg::from_spki(cert.subject_public_key_info().as_ref()),
            Err(_) => PeerAuthAlg::Unknown,
        }
    }

    /// Whether this algorithm authenticates the peer with a post-quantum signature.
    pub const fn is_post_quantum(self) -> bool {
        match self {
            // ECDSA is classical; ML-DSA certificates are an M2 path (SEAM-13 §3.13).
            PeerAuthAlg::EcdsaP256 | PeerAuthAlg::EcdsaP384 | PeerAuthAlg::Unknown => false,
        }
    }
}

impl fmt::Display for PeerAuthAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Post-handshake check: reads the negotiated version, suite and group and compares them with the
/// profile. Both sides run it before the first application frame; on any mismatch, or if a
/// value or the peer certificate is missing, the caller closes the connection without sending
/// application data and audits the downgrade (SEAM-15 §3.12.2; SEAM-13 §3.15 check 9).
pub fn verify_negotiated(
    state: &CommonState,
    profile: TlsProfile,
) -> Result<NegotiatedSecurity, TlsProfileError> {
    let version = state.protocol_version();
    let suite = state.negotiated_cipher_suite().map(|s| s.suite());
    let group = state.negotiated_key_exchange_group().map(|g| g.name());
    let peer_leaf = state.peer_certificates().and_then(|chain| chain.first());

    // SEAM-13 INV-ID-30: a weaker or unverifiable negotiation is rejected, never downgraded to.
    let (Some(version), Some(suite), Some(group), Some(peer_leaf)) =
        (version, suite, group, peer_leaf)
    else {
        return Err(TlsProfileError::Downgrade(DowngradeDetail::Incomplete));
    };
    // SEAM-13 INV-ID-30: `kms-mtls-v1` requires its exact values; `mgmt-tls-v1` accepts only TLS 1.3 and its own groups.
    if !profile.permits(version, suite, group) {
        return Err(TlsProfileError::Downgrade(DowngradeDetail::Mismatch {
            tls_version: u16::from(version),
            cipher_suite: u16::from(suite),
            kx_group: u16::from(group),
        }));
    }
    let peer_auth_alg = PeerAuthAlg::from_leaf_certificate(peer_leaf);
    // SEAM-13 INV-ID-29: hybrid key exchange is not PQ authentication; they are reported apart.
    Ok(NegotiatedSecurity {
        profile,
        tls_version: u16::from(version),
        cipher_suite: u16::from(suite),
        kx_group: u16::from(group),
        pq_key_establishment: group == NamedGroup::X25519MLKEM768,
        peer_auth_alg,
        pq_peer_authentication: peer_auth_alg.is_post_quantum(),
        resumed: matches!(state.handshake_kind(), Some(HandshakeKind::Resumed)),
    })
}

/// Why a session failed the profile check.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DowngradeDetail {
    /// The handshake has not produced a version, suite, group or peer certificate.
    Incomplete,
    /// The session negotiated these values instead of the profile's.
    Mismatch {
        /// Negotiated protocol version code point.
        tls_version: u16,
        /// Negotiated cipher-suite code point.
        cipher_suite: u16,
        /// Negotiated key-exchange group code point.
        kx_group: u16,
    },
}

/// Profile-check failure (SEAM-13 §6.1 `ID_PROFILE_DOWNGRADE`: `unsupported_feature`, not retried,
/// session closed).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsProfileError {
    /// The negotiated security is weaker than, or different from, the profile.
    Downgrade(DowngradeDetail),
}

impl TlsProfileError {
    /// The SEAM-13 error code.
    pub const fn code(&self) -> &'static str {
        match self {
            TlsProfileError::Downgrade(_) => "ID_PROFILE_DOWNGRADE",
        }
    }
}

impl fmt::Display for TlsProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsProfileError::Downgrade(DowngradeDetail::Incomplete) => {
                write!(
                    f,
                    "{}: handshake incomplete or no peer certificate",
                    self.code()
                )
            }
            TlsProfileError::Downgrade(DowngradeDetail::Mismatch {
                tls_version,
                cipher_suite,
                kx_group,
            }) => write!(
                f,
                "{}: negotiated version {tls_version:#06x}, suite {cipher_suite:#06x}, group {kx_group:#06x}",
                self.code()
            ),
        }
    }
}

impl std::error::Error for TlsProfileError {}

/// Error building a profile configuration.
#[derive(Debug)]
#[non_exhaustive]
pub enum TlsConfigError {
    /// `rustls` rejected the configuration (for example an unusable certificate or key).
    Rustls(rustls::Error),
    /// The certificate verifier could not be built (for example an empty root store).
    Verifier(rustls::server::VerifierBuilderError),
    /// A certificate chain does not have the profile's shape (`mgmt`: exactly `[MTK leaf, MK certificate]`).
    ChainShape,
    /// The key store could not provide the profile's key.
    KeyStore(crate::keystore::KeyStoreError),
    /// A pinned trust anchor or an expected peer identity is not usable (`kms_client_config_pinned_uri`).
    Identity(crate::evidence::IdCode),
}

impl fmt::Display for TlsConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsConfigError::Rustls(e) => write!(f, "TLS configuration rejected: {e}"),
            TlsConfigError::Verifier(e) => write!(f, "certificate verifier not built: {e}"),
            TlsConfigError::ChainShape => {
                f.write_str("certificate chain does not have the profile's shape")
            }
            TlsConfigError::KeyStore(e) => write!(f, "key store: {e}"),
            TlsConfigError::Identity(e) => write!(f, "pinned peer identity: {e}"),
        }
    }
}

impl std::error::Error for TlsConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            TlsConfigError::Rustls(e) => Some(e),
            TlsConfigError::Verifier(e) => Some(e),
            TlsConfigError::ChainShape => None,
            TlsConfigError::KeyStore(e) => Some(e),
            TlsConfigError::Identity(e) => Some(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kms_provider_offers_exactly_one_group_and_suite() {
        let p = kms_crypto_provider();
        let groups: Vec<NamedGroup> = p.kx_groups.iter().map(|g| g.name()).collect();
        let suites: Vec<CipherSuite> = p.cipher_suites.iter().map(|s| s.suite()).collect();
        assert_eq!(groups, vec![NamedGroup::X25519MLKEM768]);
        assert_eq!(suites, vec![CipherSuite::TLS13_AES_256_GCM_SHA384]);
        // The pinned code points (WP-M0-10 notes, fact A3; nv-stx-kms-proto registry).
        assert_eq!(u16::from(NamedGroup::X25519MLKEM768), 0x11EC);
        assert_eq!(u16::from(CipherSuite::TLS13_AES_256_GCM_SHA384), 0x1302);
        assert_eq!(u16::from(ProtocolVersion::TLSv1_3), 0x0304);
    }

    #[test]
    fn spki_prefixes_reject_truncation_and_other_curves() {
        let mut p256 = SPKI_PREFIX_ECDSA_P256.to_vec();
        p256.resize(SPKI_LEN_ECDSA_P256, 0x11);
        assert_eq!(PeerAuthAlg::from_spki(&p256), PeerAuthAlg::EcdsaP256);
        // Same prefix, wrong total length: not accepted.
        let short = p256.get(..SPKI_LEN_ECDSA_P256 - 1).unwrap_or_default();
        assert_eq!(PeerAuthAlg::from_spki(short), PeerAuthAlg::Unknown);
        let mut p384 = SPKI_PREFIX_ECDSA_P384.to_vec();
        p384.resize(SPKI_LEN_ECDSA_P384, 0x22);
        assert_eq!(PeerAuthAlg::from_spki(&p384), PeerAuthAlg::EcdsaP384);
        // A flipped curve OID byte is not accepted.
        if let Some(b) = p384.get_mut(19) {
            *b ^= 0x01;
        }
        assert_eq!(PeerAuthAlg::from_spki(&p384), PeerAuthAlg::Unknown);
        assert_eq!(PeerAuthAlg::from_spki(&[]), PeerAuthAlg::Unknown);
        assert!(!PeerAuthAlg::EcdsaP256.is_post_quantum());
    }

    /// CT-ID-27 unit part: `kms-mtls-v1` permits only its exact values.
    #[test]
    fn profile_permits_exact_or_own_groups() {
        let (v13, v12) = (ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2);
        let (s256, s128) = (
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
        );
        let kms = TlsProfile::KmsMtlsV1;
        assert!(kms.permits(v13, s256, NamedGroup::X25519MLKEM768));
        assert!(!kms.permits(v13, s256, NamedGroup::X25519));
        assert!(!kms.permits(v13, s128, NamedGroup::X25519MLKEM768));
        assert!(!kms.permits(v12, s256, NamedGroup::X25519MLKEM768));
    }

    /// CT-ID-27 unit part, `mgmt-tls-v1` (feature `mgmt-report`): TLS 1.3 with any of its own groups, classical ones
    /// included, and nothing else.
    #[cfg(feature = "mgmt-report")]
    #[test]
    fn mgmt_report_profile_permits_own_groups() {
        let (v13, v12) = (ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2);
        let (s256, s128) = (
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
        );
        let mgmt = TlsProfile::MgmtTlsV1;
        assert_eq!(mgmt.name(), "mgmt-tls-v1");
        assert!(mgmt.required().is_none());
        for g in [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
        ] {
            assert!(mgmt.permits(v13, s128, g), "{g:?}");
            assert!(!mgmt.permits(v12, s128, g), "{g:?} over TLS 1.2");
        }
        assert!(!mgmt.permits(v13, s256, NamedGroup::secp384r1));
    }

    #[test]
    fn profile_error_code_is_seam_13() {
        let e = TlsProfileError::Downgrade(DowngradeDetail::Incomplete);
        assert_eq!(e.code(), "ID_PROFILE_DOWNGRADE");
        assert!(e.to_string().starts_with("ID_PROFILE_DOWNGRADE: "));
    }
}
