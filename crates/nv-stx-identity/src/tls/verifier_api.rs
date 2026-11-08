//! The `verifier.api` TLS profile before device admission (SEAM-12 0x0040 under `tls.service`; SEAM-13 §3.17
//! INV-ID-44; WP-D3-17 slice 1).
//!
//! * **Server** ([`verifier_api_server_config`]): the verifier's `svc` leaf of role `verifier`, SEAM-12's
//!   `tls.service` row (`nv_stx_net::tls::service_server_config`), ALPN `nvid/1`, and a mandatory client certificate
//!   judged by [`MkPinnedClientVerifier`].
//! * **Caller before admission** ([`MkPinnedClientVerifier`]): exactly one certificate, a card's `MK` certificate
//!   (`CN=mk.<node_id>`, §3.12 profile `mgmt`, `MK` column), whose `NodeFingerprint` over that `NodeId` and its public
//!   key is one of the administrator-approved associations. The certificate is authenticated by the pin, never by a
//!   CA or its validity; the TLS `CertificateVerify` (ECDSA P-256 SHA-256, TLS 1.3 only) proves the caller holds `MK`.
//!   [`MkPinnedClientVerifier::caller`] names the `NodeId` the connection may act for, and nothing else.
//! * **Client** ([`verifier_api_client_config`]): presents its `MK` certificate and accepts a server chain that
//!   verifies to the caller's anchors with serverAuth and whose leaf URI names role `verifier` in the expected trust
//!   domain. The leaf has no DNS or IP name, so no host name is compared: the anchors and the URI are the identity.

use core::fmt;
use std::sync::Arc;

use rustls::client::ResolvesClientCert;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls13_signature,
};
use rustls::pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, NoKeyLog,
    ServerConfig, SignatureScheme,
};

use super::TlsConfigError;
use super::mgmt::MgmtPin;
use crate::cert::verify_chain_to_bundle;
use crate::names::svc_uri_of;
use crate::verifier_rpc::ALPN;
use nv_stx_net::tls::{NodeCertSource, SERVICE_KX_GROUPS, ServerIdentity, service_server_config};
use nv_stx_types::id::NodeId;
use nv_stx_types::topology::ServiceRole;

/// The ALPN list of `verifier.api`: `nvid/1` only.
pub static VERIFIER_ALPN: [&[u8]; 1] = [ALPN];

/// Signatures of this profile: ECDSA P-256 with SHA-256 only (the `MK` and the `svc` leaf keys, §3.5, §3.12).
static SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::aws_lc_rs::ECDSA_P256_SHA256],
    mapping: &[(
        SignatureScheme::ECDSA_NISTP256_SHA256,
        &[webpki::aws_lc_rs::ECDSA_P256_SHA256],
    )],
};

/// The provider of both ends: SEAM-12 `tls.service`'s groups and this profile's signatures.
pub fn verifier_api_crypto_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: SERVICE_KX_GROUPS.to_vec(),
        signature_verification_algorithms: SIG_ALGS,
        ..aws_lc_rs::default_provider()
    }
}

/// The administrator-approved `(NodeId, MK fingerprint)` associations (SEAM-13 §3.17, `node.mk_fingerprint`) and the
/// client-certificate verifier they define (INV-ID-44).
#[derive(Debug, Clone)]
pub struct MkPinnedClientVerifier {
    associations: Arc<[MgmtPin]>,
}

impl MkPinnedClientVerifier {
    /// A verifier accepting exactly `associations`.
    pub fn new(associations: Vec<MgmtPin>) -> Self {
        Self {
            associations: associations.into(),
        }
    }

    /// The association a presented chain matches: exactly one certificate, an `MK` certificate whose pin is
    /// approved. `None` refuses.
    pub fn caller(&self, chain: &[CertificateDer<'_>]) -> Option<MgmtPin> {
        let [mk] = chain else {
            return None;
        };
        let pin = MgmtPin::from_mk_certificate(mk).ok()?;
        // SEAM-13 INV-ID-44: only an administrator-associated MK, and the NodeId its association names.
        self.associations.contains(&pin).then_some(pin)
    }
}

impl ClientCertVerifier for MkPinnedClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if !intermediates.is_empty() {
            return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
        }
        // SEAM-13 INV-ID-44: an MK certificate not in the associations fails the handshake.
        self.caller(core::slice::from_ref(end_entity))
            .map(|_| ClientCertVerified::assertion())
            .ok_or(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("verifier.api is TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // The proof that the caller holds the pinned MK's private key.
        verify_tls13_signature(message, cert, dss, &SIG_ALGS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

/// The server's one certificate.
#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl NodeCertSource for Fixed {
    fn current(&self) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// The `verifier.api` server configuration: `leaf` (the verifier's `svc` leaf and its key) under SEAM-12
/// `tls.service`, ALPN `nvid/1`, clients judged by `clients`.
///
/// # Errors
/// [`TlsConfigError::Rustls`] when the leaf and key do not match or SEAM-12's builder refuses.
pub fn verifier_api_server_config(
    leaf: Arc<CertifiedKey>,
    clients: Arc<MkPinnedClientVerifier>,
) -> Result<ServerConfig, TlsConfigError> {
    leaf.keys_match().map_err(TlsConfigError::Rustls)?;
    service_server_config(
        ServerIdentity::Node(Arc::new(Fixed(leaf))),
        clients,
        &VERIFIER_ALPN,
    )
    .map_err(|e| TlsConfigError::Rustls(Error::General(e.to_string())))
}

/// The `verifier.api` server-certificate check of a caller: the chain verifies to `anchors` with serverAuth at the
/// handshake time, and the leaf's URI names role `verifier` in `trust_domain`.
pub struct VerifierServerCheck {
    anchors: Vec<TrustAnchor<'static>>,
    trust_domain: String,
}

impl fmt::Debug for VerifierServerCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifierServerCheck")
            .field("anchors", &self.anchors.len())
            .field("trust_domain", &self.trust_domain)
            .finish()
    }
}

impl VerifierServerCheck {
    /// A check against `anchors` for a verifier of `trust_domain`.
    pub fn new(anchors: Vec<TrustAnchor<'static>>, trust_domain: &str) -> Self {
        Self {
            anchors,
            trust_domain: trust_domain.to_owned(),
        }
    }

    /// A check against one root certificate (for a development verifier, the WP-D0-08 development root).
    ///
    /// # Errors
    /// [`TlsConfigError::ChainShape`] when `root` does not parse as a trust anchor.
    pub fn from_root(
        root: &CertificateDer<'_>,
        trust_domain: &str,
    ) -> Result<Self, TlsConfigError> {
        let anchor = webpki::anchor_from_trusted_cert(root)
            .map_err(|_| TlsConfigError::ChainShape)?
            .to_owned();
        Ok(Self::new(vec![anchor], trust_domain))
    }
}

impl ServerCertVerifier for VerifierServerCheck {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let mut chain = Vec::with_capacity(intermediates.len().saturating_add(1));
        chain.push(end_entity.clone());
        chain.extend(intermediates.iter().cloned());
        verify_chain_to_bundle(&chain, &self.anchors, now, webpki::KeyUsage::server_auth())
            .map_err(|_| Error::InvalidCertificate(CertificateError::UnknownIssuer))?;
        let uri = svc_uri_of(end_entity.as_ref())
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        // The server is the `svc` leaf `verifier` of the expected trust domain (SEAM-13 §3.13).
        if uri.role() != ServiceRole::Verifier || uri.trust_domain() != self.trust_domain {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("verifier.api is TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &SIG_ALGS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

/// Always presents the caller's `MK` certificate.
#[derive(Debug)]
struct MkClientCert(Arc<CertifiedKey>);

impl ResolvesClientCert for MkClientCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        sigschemes
            .contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The client configuration of a card before admission: TLS 1.3, `tls.service`'s groups, ALPN `nvid/1`, no early
/// data, no key log; presents `mk` (its `MK` certificate alone, with a signer over the `MK`, for example
/// [`super::mgmt::KeyStoreTlsKey`]) and checks the server with `server`.
///
/// # Errors
/// [`TlsConfigError::Rustls`] if rustls refuses the protocol and provider combination.
pub fn verifier_api_client_config(
    mk: Arc<CertifiedKey>,
    server: VerifierServerCheck,
) -> Result<ClientConfig, TlsConfigError> {
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(verifier_api_crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsConfigError::Rustls)?
        .dangerous()
        // The anchors and the leaf URI replace the host-name check; verification is not disabled.
        .with_custom_certificate_verifier(Arc::new(server))
        .with_client_cert_resolver(Arc::new(MkClientCert(mk)));
    cfg.alpn_protocols = VERIFIER_ALPN.iter().map(|p| p.to_vec()).collect();
    cfg.enable_early_data = false;
    cfg.key_log = Arc::new(NoKeyLog);
    Ok(cfg)
}

/// The `NodeId` an `MK` certificate names, when it is one of `verifier`'s associations (a convenience for the
/// serving side after the handshake: rustls's `peer_certificates`).
pub fn associated_node(
    verifier: &MkPinnedClientVerifier,
    peer: Option<&[CertificateDer<'_>]>,
) -> Option<NodeId> {
    peer.and_then(|c| verifier.caller(c)).map(|p| p.node_id)
}
