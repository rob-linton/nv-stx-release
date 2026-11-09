//! The `kms-mtls-v1` server-certificate verifier that authenticates nv-stx-kms by its SEAM-13 §3.12 identity URI, not
//! by a DNS name (SEAM-15 §3.12.2 "Server authentication": a KMS member certificate, role `kms`, chained to the pinned
//! KMS trust anchors). [`super::kms_client_config_pinned_uri`] installs it.
//!
//! First failure wins:
//! 1. webpki verifies the leaf to exactly the one pinned root, for serverAuth (the EKU extension required), at the
//!    handshake time, with the KMS profile's certificate-signature algorithms ([`super::KMS_SIG_ALGS`]). webpki
//!    applies the EKU requirement to every certificate of the path below the anchor, so an intermediate CA must list
//!    serverAuth too (the development root issues its leaves directly, with no intermediate);
//! 2. the leaf carries exactly one SAN URI;
//! 3. that URI equals the expected `nvstx://<domain>/<cluster>/node/<node>/role/kms` byte for byte.
//!
//! The `ServerName` the client dialled (`kms.local` on the colocated socket) is not compared: a DNS SAN alone never
//! authenticates the KMS, and a DNS SAN beside the right URI is neither required nor refused. SAN URIs are read with
//! `rustls-webpki`'s `valid_uri_names` (no first-party ASN.1 parsing); that iterator skips a URI that is not UTF-8, so
//! such a URI is neither counted nor accepted as the identity.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::verify_tls13_signature;
use rustls::pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};

use super::KMS_SIG_ALGS;
use super::mgmt::cert_error;
use crate::evidence::IdCode;
use crate::names::parse_svc_uri;
use nv_stx_types::ServiceRole;

/// `id-kp-serverAuth` (1.3.6.1.5.5.7.3.1), the DER OID content webpki's `KeyUsage::required` takes.
const EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

/// The pinned-root, identity-URI verifier of `kms-mtls-v1` (module doc).
#[derive(Debug)]
pub(super) struct KmsUriVerifier {
    anchor: TrustAnchor<'static>,
    expected_uri: String,
}

impl KmsUriVerifier {
    /// A verifier for KMS leaves under `pinned_root` naming exactly `expected_uri`.
    ///
    /// # Errors
    /// * `ID_CERT_CHAIN_INVALID`: `pinned_root` is not a certificate webpki reads as a trust anchor;
    /// * `ID_TRUST_DOMAIN_MISMATCH`: `expected_uri` is not a §3.12 `svc-uri` ([`parse_svc_uri`]);
    /// * `ID_ROLE_MISMATCH`: `expected_uri` names a role other than `kms`.
    pub(super) fn new(
        pinned_root: &CertificateDer<'_>,
        expected_uri: &str,
    ) -> Result<Self, IdCode> {
        let anchor = webpki::anchor_from_trusted_cert(pinned_root)
            .map_err(|_| IdCode::CertChainInvalid)?
            .to_owned();
        // SEAM-13 INV-ID-37: the expected identity is a §3.12 identity URI, never a free string compared loosely
        let parsed = parse_svc_uri(expected_uri)?;
        if parsed.role() != ServiceRole::Kms {
            return Err(IdCode::RoleMismatch);
        }
        Ok(Self {
            anchor,
            expected_uri: expected_uri.to_owned(),
        })
    }
}

impl ServerCertVerifier for KmsUriVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let leaf = webpki::EndEntityCert::try_from(end_entity).map_err(cert_error)?;
        // SEAM-13 INV-ID-30: the chain ends at exactly the pinned root, serverAuth required, valid now, and only the
        // KMS profile's signature algorithms; an unpinned root or a weaker algorithm is refused, never downgraded to
        leaf.verify_for_usage(
            KMS_SIG_ALGS.all,
            core::slice::from_ref(&self.anchor),
            intermediates,
            now,
            webpki::KeyUsage::required(EKU_SERVER_AUTH),
            None,
            None,
        )
        .map_err(cert_error)?;
        // SEAM-13 INV-ID-37: exactly one SAN URI; none, or two, makes the leaf's identity absent or ambiguous
        let mut uris = leaf.valid_uri_names();
        let (Some(uri), None) = (uris.next(), uris.next()) else {
            return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
        };
        // SEAM-13 INV-ID-17: the identity is the whole URI (trust domain, cluster, node, role kms), compared byte for
        // byte; the dialled ServerName and any DNS SAN carry no identity here
        if uri.as_bytes() != self.expected_uri.as_bytes() {
            return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // SEAM-13 INV-ID-30: kms-mtls-v1 is TLS 1.3 only; a TLS 1.2 signature is never accepted
        Err(Error::General("kms-mtls-v1 is TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &KMS_SIG_ALGS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        KMS_SIG_ALGS.supported_schemes()
    }
}
