//! `mgmt-tls-v1` on `agent.mgmt` (SEAM-13 §3.13 "`mgmt-tls-v1` on `agent.mgmt`", 0.21; INV-ID-54).
//!
//! * **Server.** The listener's `rustls::ServerConfig` is SEAM-12's `nv-stx-net::tls::server_config(tls.mgmt, ...)`;
//!   this module supplies the certificate that SEAM-12's `CertResolver` returns: [`mgmt_certified_key`], the chain
//!   `[MTK leaf, MK certificate]` (§3.12 profile `mgmt`) with a signing key that calls [`ServiceKeyStore::sign`].
//! * **Client.** [`mgmt_client_config`] authenticates the server only by the administrator-approved
//!   [`MgmtPin`] (`NodeId` and `MK` fingerprint) through [`MgmtPinVerifier`]: no CA store, OS trust store or host name.

use core::fmt;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls13_signature,
};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, NoKeyLog, SignatureAlgorithm,
    SignatureScheme,
};

use super::TlsConfigError;
use crate::keystore::ServiceKeyStore;
use crate::node::NodeFingerprint;
use nv_stx_types::id::NodeId;

/// The `mgmt-tls-v1` key-exchange groups, exactly SEAM-12's `tls.mgmt` order ("same preference order as `tls.s3`"):
/// hybrid preferred, classical permitted, nothing else (the aws-lc-rs default list also carries secp384r1).
pub static MGMT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    aws_lc_rs::kx_group::X25519MLKEM768,
    aws_lc_rs::kx_group::X25519,
    aws_lc_rs::kx_group::SECP256R1,
];

/// ALPN of `mgmt-tls-v1` (SEAM-13 §3.13): `h2`, then `http/1.1`.
pub const MGMT_ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// Certificate signatures of the `mgmt` profile: ECDSA P-256 with SHA-256 only, in the chain and in `CertificateVerify`.
static MGMT_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::aws_lc_rs::ECDSA_P256_SHA256],
    mapping: &[(
        SignatureScheme::ECDSA_NISTP256_SHA256,
        &[webpki::aws_lc_rs::ECDSA_P256_SHA256],
    )],
};

/// `id-kp-serverAuth` (1.3.6.1.5.5.7.3.1), the DER OID content webpki's `KeyUsage::required` takes.
const EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

/// The aws-lc-rs provider with the `mgmt-tls-v1` groups and signature algorithms.
pub fn mgmt_crypto_provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: MGMT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: MGMT_SIG_ALGS,
        ..aws_lc_rs::default_provider()
    }
}

/// A TLS signing key held in a [`ServiceKeyStore`]: each handshake signature is `ServiceKeyStore::sign`, so the private
/// key never leaves the store (SEAM-13 INV-ID-14). ECDSA_NISTP256_SHA256 only.
pub struct KeyStoreTlsKey {
    store: Arc<dyn ServiceKeyStore + Send + Sync>,
    name: String,
    spki: Vec<u8>,
}

impl KeyStoreTlsKey {
    /// The signing key for `name` in `store`; reads only the public key.
    ///
    /// # Errors
    /// The store's error if the key cannot be read.
    pub fn new(
        store: Arc<dyn ServiceKeyStore + Send + Sync>,
        name: &str,
    ) -> Result<Self, crate::keystore::KeyStoreError> {
        let spki = store.public_key_spki(name)?;
        Ok(Self {
            store,
            name: name.to_owned(),
            spki,
        })
    }
}

impl fmt::Debug for KeyStoreTlsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key name only: the store holds the key and nothing here can print it.
        f.debug_struct("KeyStoreTlsKey")
            .field("name", &self.name)
            .finish()
    }
}

impl SigningKey for KeyStoreTlsKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| {
                Box::new(KeyStoreTlsSigner {
                    store: Arc::clone(&self.store),
                    name: self.name.clone(),
                }) as Box<dyn Signer>
            })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

struct KeyStoreTlsSigner {
    store: Arc<dyn ServiceKeyStore + Send + Sync>,
    name: String,
}

impl fmt::Debug for KeyStoreTlsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyStoreTlsSigner")
            .field("name", &self.name)
            .finish()
    }
}

impl Signer for KeyStoreTlsSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        // SEAM-13 INV-ID-14: the store signs; the error carries no key material.
        self.store
            .sign(&self.name, message)
            .map_err(|e| Error::General(format!("management TLS key: {e}")))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

/// The certificate SEAM-12's `CertResolver` returns for `agent.mgmt` (SEAM-13 §3.13): `chain` (`[MTK leaf, MK
/// certificate]`, from [`crate::cert::issue_mgmt_chain`]) with the store's `mtk_name` key as its signer.
///
/// # Errors
/// [`TlsConfigError::ChainShape`] unless the chain has exactly two certificates; [`TlsConfigError::KeyStore`] if the
/// key cannot be read; [`TlsConfigError::Rustls`] if the leaf's public key is not the store's `mtk_name` key, so a
/// mismatched chain fails here, never in a handshake.
pub fn mgmt_certified_key(
    chain: Vec<CertificateDer<'static>>,
    store: Arc<dyn ServiceKeyStore + Send + Sync>,
    mtk_name: &str,
) -> Result<CertifiedKey, TlsConfigError> {
    // SEAM-13 INV-ID-54: the server presents exactly [MTK leaf, MK certificate].
    if chain.len() != 2 {
        return Err(TlsConfigError::ChainShape);
    }
    let key = KeyStoreTlsKey::new(store, mtk_name).map_err(TlsConfigError::KeyStore)?;
    let ck = CertifiedKey::new(chain, Arc::new(key));
    // SEAM-13 INV-ID-14: the leaf must carry the store's MTK public key, or the chain belongs to another key.
    ck.keys_match().map_err(TlsConfigError::Rustls)?;
    Ok(ck)
}

/// The administrator-approved identity of a node's management endpoint (SEAM-13 §3.5, §3.13): its `NodeId` and the
/// `nvfp1:` fingerprint over that `NodeId` and `MK`. A fingerprint alone cannot be checked, because the `NodeId` is
/// inside the digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MgmtPin {
    /// The node's `NodeId`.
    pub node_id: NodeId,
    /// `NodeFingerprint::compute(node_id, MK SubjectPublicKeyInfo)`.
    pub fingerprint: NodeFingerprint,
}

/// DER of the `commonName` attribute type (2.5.4.3) as it appears inside a `Name`.
const OID_COMMON_NAME: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];

/// The one `commonName` of a DER `Name` body (webpki's `TrustAnchor::subject`), a UTF8String or PrintableString in
/// short-form length. `None` if there is none, more than one, or another encoding.
fn subject_common_name(subject: &[u8]) -> Option<&str> {
    let at = subject
        .windows(OID_COMMON_NAME.len())
        .position(|w| w == OID_COMMON_NAME)?;
    let rest = subject.get(at.checked_add(OID_COMMON_NAME.len())?..)?;
    let (&tag, rest) = rest.split_first()?;
    if tag != 0x0C && tag != 0x13 {
        return None;
    }
    let (&len, rest) = rest.split_first()?;
    if len >= 0x80 {
        return None;
    }
    let value = rest.get(..usize::from(len))?;
    let after = rest.get(usize::from(len)..)?;
    if after
        .windows(OID_COMMON_NAME.len())
        .any(|w| w == OID_COMMON_NAME)
    {
        return None;
    }
    core::str::from_utf8(value).ok()
}

impl MgmtPin {
    /// The pin named by an operator's copy of a node's `MK` certificate (the file `nv-stxctl --ca-file` reads, which
    /// the agent writes at start): the `NodeId` of its subject `CN=mk.<node_id>` (§3.12, `MK` column) and the
    /// fingerprint over that `NodeId` and the certificate's public key. The file is the trust anchor the operator
    /// chose; a live chain is then checked against this pin by [`MgmtPinVerifier`] exactly as against an entered one,
    /// so a certificate naming another node or key yields a pin no other card's chain satisfies.
    ///
    /// # Errors
    /// [`TlsConfigError::ChainShape`] for a certificate that does not parse, has no single `mk.<node_id>` common name,
    /// or whose public key cannot be fingerprinted.
    pub fn from_mk_certificate(mk: &CertificateDer<'_>) -> Result<Self, TlsConfigError> {
        let anchor =
            webpki::anchor_from_trusted_cert(mk).map_err(|_| TlsConfigError::ChainShape)?;
        let node_id = subject_common_name(anchor.subject.as_ref())
            .and_then(|cn| cn.strip_prefix("mk."))
            .and_then(|text| NodeId::parse_text(text).ok())
            .ok_or(TlsConfigError::ChainShape)?;
        let spki =
            spki_der(anchor.subject_public_key_info.as_ref()).ok_or(TlsConfigError::ChainShape)?;
        let fingerprint = NodeFingerprint::compute(node_id.as_bytes(), &spki)
            .map_err(|_| TlsConfigError::ChainShape)?;
        Ok(Self {
            node_id,
            fingerprint,
        })
    }
}

/// The `mgmt-tls-v1` server-certificate verifier (SEAM-13 §3.13 item 2; INV-ID-54). First failure wins:
/// (a) the chain is exactly `[leaf, MK certificate]`; (b) the fingerprint over the pinned `NodeId` and certificate 2's
/// public key equals the pin; (c) webpki verifies the leaf under that key alone (ECDSA P-256 SHA-256, EKU serverAuth
/// required, valid now). The server name is not compared: the pin is the identity.
#[derive(Debug)]
pub struct MgmtPinVerifier {
    pin: MgmtPin,
}

impl MgmtPinVerifier {
    /// A verifier for `pin`.
    pub fn new(pin: MgmtPin) -> Self {
        Self { pin }
    }
}

/// Re-wraps webpki's `subjectPublicKeyInfo` value (the content of the SEQUENCE) as full DER, the form the fingerprint
/// is computed over at activation (`ServiceKeyStore::public_key_spki`).
fn spki_der(content: &[u8]) -> Option<Vec<u8>> {
    let len = content.len();
    let mut out = Vec::with_capacity(len + 4);
    out.push(0x30);
    if len < 0x80 {
        out.push(u8::try_from(len).ok()?);
    } else if len <= 0xff {
        out.extend_from_slice(&[0x81, u8::try_from(len).ok()?]);
    } else {
        out.push(0x82);
        out.extend_from_slice(&u16::try_from(len).ok()?.to_be_bytes());
    }
    out.extend_from_slice(content);
    Some(out)
}

/// Maps a webpki chain error to the rustls certificate error a client reports (also used by `tls::kms_uri`).
pub(super) fn cert_error(e: webpki::Error) -> Error {
    let ce = match e {
        webpki::Error::CertExpired { .. } => CertificateError::Expired,
        webpki::Error::CertNotValidYet { .. } => CertificateError::NotValidYet,
        webpki::Error::UnknownIssuer => CertificateError::UnknownIssuer,
        webpki::Error::InvalidSignatureForPublicKey
        | webpki::Error::UnsupportedSignatureAlgorithmContext(_)
        | webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => {
            CertificateError::BadSignature
        }
        #[allow(deprecated)]
        webpki::Error::RequiredEkuNotFound | webpki::Error::RequiredEkuNotFoundContext(_) => {
            CertificateError::InvalidPurpose
        }
        _ => CertificateError::BadEncoding,
    };
    Error::InvalidCertificate(ce)
}

impl ServerCertVerifier for MgmtPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // SEAM-13 INV-ID-54: (a) exactly [MTK leaf, MK certificate].
        let [mk_cert] = intermediates else {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        };
        let anchor = webpki::anchor_from_trusted_cert(mk_cert)
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        // SEAM-13 INV-ID-54: (b) the presented MK must be the pinned one (NodeFingerprint equality is constant time).
        let spki = spki_der(anchor.subject_public_key_info.as_ref())
            .ok_or(Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let presented = NodeFingerprint::compute(self.pin.node_id.as_bytes(), &spki)
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if presented != self.pin.fingerprint {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        // SEAM-13 INV-ID-54: (c) the leaf under the pinned MK alone, serverAuth required, valid now.
        let leaf = webpki::EndEntityCert::try_from(end_entity).map_err(cert_error)?;
        leaf.verify_for_usage(
            MGMT_SIG_ALGS.all,
            &[anchor],
            &[],
            now,
            webpki::KeyUsage::required(EKU_SERVER_AUTH),
            None,
            None,
        )
        .map_err(cert_error)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // SEAM-13 INV-ID-30: mgmt-tls-v1 is TLS 1.3 only; a TLS 1.2 signature is never accepted.
        Err(Error::General("mgmt-tls-v1 is TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &MGMT_SIG_ALGS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

/// The `mgmt-tls-v1` client configuration (SEAM-13 §3.13 item 2): TLS 1.3 only, [`MGMT_KX_GROUPS`], ALPN
/// [`MGMT_ALPN`], early data never sent, no key log, resumption allowed, and the server authenticated only by `pin`.
///
/// # Errors
/// [`TlsConfigError::Rustls`] if rustls refuses the protocol and provider combination.
pub fn mgmt_client_config(pin: MgmtPin) -> Result<ClientConfig, TlsConfigError> {
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(mgmt_crypto_provider()))
        // SEAM-13 INV-ID-30: TLS 1.3 only.
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsConfigError::Rustls)?
        // The custom verifier replaces the WebPKI CA verifier with the pin; verification is not disabled
        // (SEAM-13 INV-ID-54).
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(MgmtPinVerifier::new(pin)))
        .with_no_client_auth();
    // SEAM-13 INV-ID-21: the client never sends early data.
    cfg.enable_early_data = false;
    cfg.key_log = Arc::new(NoKeyLog);
    cfg.alpn_protocols = MGMT_ALPN.iter().map(|p| p.to_vec()).collect();
    Ok(cfg)
}

/// (S4.14 keys-list e2e) [`mgmt_client_config`] for a service caller of `agent.mgmt` (SEAM-13 §3.13.1 rule 2: CP-023's
/// `plugin-worker/q/cp-023` on E-23): the same server pin, and the caller's own `svc` chain (`chain`, DER, leaf first)
/// presented as the client certificate, signed by `key` inside its key store (INV-ID-14). Resumption is disabled: each
/// request is one fresh handshake under the current leaf, so a revoked or rotated leaf never rides an old session.
///
/// # Errors
/// [`TlsConfigError::Rustls`] if rustls refuses the protocol and provider combination.
pub fn mgmt_client_config_with_leaf(
    pin: MgmtPin,
    chain: Vec<CertificateDer<'static>>,
    key: KeyStoreTlsKey,
) -> Result<ClientConfig, TlsConfigError> {
    let certified = Arc::new(CertifiedKey::new(chain, Arc::new(key)));
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(mgmt_crypto_provider()))
        // SEAM-13 INV-ID-30: TLS 1.3 only.
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsConfigError::Rustls)?
        // SEAM-13 INV-ID-54: the server is authenticated by the pin alone; verification is not disabled
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(MgmtPinVerifier::new(pin)))
        .with_client_cert_resolver(Arc::new(FixedLeaf(certified)));
    // SEAM-13 INV-ID-21: the client never sends early data.
    cfg.enable_early_data = false;
    cfg.key_log = Arc::new(NoKeyLog);
    cfg.resumption = rustls::client::Resumption::disabled();
    // the service routes speak HTTP/1.1 (one of MGMT_ALPN): offering only it never lands a caller on h2
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Always presents the one chain and key (the caller's own leaf), whatever the server's hints.
#[derive(Debug)]
struct FixedLeaf(Arc<CertifiedKey>);

impl rustls::client::ResolvesClientCert for FixedLeaf {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}
