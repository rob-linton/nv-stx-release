//! TLS to the BMC: rustls on the aws-lc-rs provider (SEAM-01 INV-WS-52), TLS 1.3 only, with the server authenticated
//! by the configured [`CertPin`] alone.
//!
//! The BMC presents a self-signed certificate (fsp01 evidence `bf3-bmc-readonly-20261112`), so no CA path exists to
//! verify. [`PinnedCertVerifier`] therefore accepts exactly one thing: a leaf whose SPKI (or whole DER) hashes to the
//! pin, compared in constant time. There is no system trust store, no CA bundle, no hostname-only trust and no
//! fallback; the name dialled and the certificate's validity dates are not consulted (the pin is the trust, and the
//! card's clock may be unsynced: SEAM-26 §3.28 `clock/system`). The handshake signature is still verified against the
//! presented leaf's key, so a peer that copies the certificate without its key fails.
//!
//! Resumption and early data are off; the one ALPN offered is `http/1.1`.

use std::fmt;
use std::sync::Arc;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs as provider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error, SignatureScheme};

use crate::config::CertPin;

/// The one ALPN the client offers.
pub const ALPN: &[u8] = b"http/1.1";

/// Why the TLS client configuration could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsConfigError(pub String);

impl fmt::Display for TlsConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tls configuration: {}", self.0)
    }
}

impl std::error::Error for TlsConfigError {}

/// The BMC certificate verifier: the pin and nothing else (module doc).
pub struct PinnedCertVerifier {
    pin: CertPin,
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for PinnedCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedCertVerifier")
            .field("pin", &self.pin)
            .finish_non_exhaustive()
    }
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, b).as_ref());
    out
}

/// The SHA-256 of a DER leaf's SubjectPublicKeyInfo (outer SEQUENCE included), parsed by rustls-webpki. `None` when the
/// certificate does not parse.
#[must_use]
pub fn leaf_spki_sha256(leaf_der: &[u8]) -> Option<[u8; 32]> {
    let der = CertificateDer::from(leaf_der);
    webpki::EndEntityCert::try_from(&der)
        .ok()
        .map(|c| sha256(c.subject_public_key_info().as_ref()))
}

/// The SHA-256 of a DER leaf certificate.
#[must_use]
pub fn leaf_cert_sha256(leaf_der: &[u8]) -> [u8; 32] {
    sha256(leaf_der)
}

impl PinnedCertVerifier {
    /// A verifier for `pin`.
    #[must_use]
    pub fn new(pin: CertPin) -> Self {
        Self {
            pin,
            provider: Arc::new(provider::default_provider()),
        }
    }
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // SEAM-26 INV-NVP-34: the presented leaf must hash to the pin; nothing else is trusted (the R1 pin rule)
        let (got, want) = match self.pin {
            CertPin::Spki(want) => (
                leaf_spki_sha256(end_entity)
                    .ok_or(Error::InvalidCertificate(CertificateError::BadEncoding))?,
                want,
            ),
            CertPin::Cert(want) => (leaf_cert_sha256(end_entity), want),
        };
        verify_slices_are_equal(&got, &want).map_err(|_| {
            Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        })?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // the configuration offers TLS 1.3 only (module doc)
        Err(Error::General("TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The client configuration: TLS 1.3, aws-lc-rs, [`PinnedCertVerifier`] for `pin`, no client certificate (the BMC
/// authenticates the request with basic authentication), no resumption, no early data, ALPN [`ALPN`].
///
/// # Errors
/// [`TlsConfigError`] if rustls refuses the protocol and provider combination.
pub fn client_config(pin: CertPin) -> Result<Arc<ClientConfig>, TlsConfigError> {
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsConfigError(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier::new(pin)))
        .with_no_client_auth();
    cfg.resumption = Resumption::disabled();
    cfg.enable_early_data = false;
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(cfg))
}
