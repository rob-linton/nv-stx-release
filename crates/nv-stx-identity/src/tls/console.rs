//! The card's client side of `console-tls-v1` (SEAM-13 §3.13.1; SEAM-23 §3.4.1 "verify server cert against pin";
//! WP-D0-09 slice 2a): the card dials `console.api` and authenticates the console only by the pin the operator
//! registered (`0x8021` key 4 and key 3), never through an OS trust store, a CA bundle or a disabled check.
//!
//! The pin (nv-stx3's G2 ruling of 7 November 2026, SEAM-23 owner): `anchor_sha256` is the SHA-256 of the anchor
//! certificate's DER. The card stores no CA bytes, so the anchor must be one of the certificates the console presents.
//! [`ConsolePinVerifier`] checks, first failure wins:
//! 1. a presented certificate whose DER hashes to `anchor_sha256` exists ([`CertificateError::UnknownIssuer`]
//!    otherwise);
//! 2. webpki verifies the leaf to that anchor alone (ECDSA P-256/P-384, serverAuth, valid now; the other presented
//!    certificates are intermediates). An expired leaf is [`CertificateError::Expired`];
//! 3. the leaf is valid for the pinned console identity, a DNS name ([`CertificateError::NotValidForName`]);
//! 4. when the pin has an SPKI hash, the leaf's SubjectPublicKeyInfo hashes to it
//!    ([`CertificateError::ApplicationVerificationFailure`]).
//!
//! The card maps these (G3): 1, 2 and 4 to `ID_CERT_CHAIN_INVALID`, an expired leaf to `ID_CERT_EXPIRED`, a leaf not
//! yet valid ([`CertificateError::NotValidYet`]) to `ID_TIME_UNTRUSTED` (CT-CON-42), 3 to `CON_WRONG_CONSOLE`.
//!
//! The `nvcc/1` channel (S1.9 C1b-2, R-C9) dials with [`console_channel_client_config`]: the same profile and verifier,
//! ALPN exactly `h2`, and the card's management credential as the client certificate.

use std::sync::Arc;

use ::aws_lc_rs::constant_time::verify_slices_are_equal;
use ::aws_lc_rs::digest::{SHA256, digest};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, Resumption};
use rustls::crypto::{
    CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls13_signature,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, NoKeyLog, SignatureScheme,
};

use super::TlsConfigError;

/// The client's key-exchange groups: SEAM-12 `tls.console`'s (hybrid preferred, classical permitted).
pub static CONSOLE_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    aws_lc_rs::kx_group::X25519MLKEM768,
    aws_lc_rs::kx_group::X25519,
    aws_lc_rs::kx_group::SECP256R1,
];

/// The one ALPN the card offers: the console's create and redeem are HTTP/1.1 exchanges.
pub const CONSOLE_CLIENT_ALPN: &[u8] = b"http/1.1";

/// Certificate signatures of `console-tls-v1`: ECDSA P-256 and P-384, in the chain and in `CertificateVerify`.
static CONSOLE_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        webpki::aws_lc_rs::ECDSA_P256_SHA256,
        webpki::aws_lc_rs::ECDSA_P384_SHA384,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[webpki::aws_lc_rs::ECDSA_P256_SHA256],
        ),
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[webpki::aws_lc_rs::ECDSA_P384_SHA384],
        ),
    ],
};

/// `id-kp-serverAuth` (1.3.6.1.5.5.7.3.1), DER OID content.
const EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

/// What the card pins for its console (`0x8021` keys 3 and 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolePin {
    /// SHA-256 of the anchor certificate's DER (G2); the anchor must be presented.
    pub anchor_sha256: [u8; 32],
    /// SHA-256 of the console leaf's SubjectPublicKeyInfo, when pinned.
    pub spki_sha256: Option<[u8; 32]>,
    /// The console identity: the DNS name the leaf must be valid for, and the SNI the card sends.
    pub identity: String,
}

/// The `console-tls-v1` server-certificate verifier of the card (module doc).
#[derive(Debug)]
pub struct ConsolePinVerifier {
    pin: ConsolePin,
}

impl ConsolePinVerifier {
    /// A verifier for `pin`.
    pub fn new(pin: ConsolePin) -> Self {
        Self { pin }
    }
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, b).as_ref());
    out
}

fn cert_error(e: webpki::Error) -> Error {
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

impl ServerCertVerifier for ConsolePinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // SEAM-23 INV-CON-13: ruling G4 (1) the pinned anchor is one of the presented certificates; never a system root
        let is_anchor = |c: &CertificateDer<'_>| {
            verify_slices_are_equal(&sha256(c), &self.pin.anchor_sha256).is_ok()
        };
        let anchor_cert = core::iter::once(end_entity)
            .chain(intermediates.iter())
            .find(|c| is_anchor(c))
            .ok_or(Error::InvalidCertificate(CertificateError::UnknownIssuer))?;
        let anchor = webpki::anchor_from_trusted_cert(anchor_cert)
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let others: Vec<CertificateDer<'_>> = intermediates
            .iter()
            .filter(|c| !is_anchor(c))
            .cloned()
            .collect();
        // (2) the leaf chains to that anchor alone, serverAuth, valid now
        let leaf = webpki::EndEntityCert::try_from(end_entity).map_err(cert_error)?;
        leaf.verify_for_usage(
            CONSOLE_SIG_ALGS.all,
            &[anchor],
            &others,
            now,
            webpki::KeyUsage::required(EKU_SERVER_AUTH),
            None,
            None,
        )
        .map_err(cert_error)?;
        // (3) SEAM-23 INV-CON-03: the leaf names the pinned console identity, whatever name was dialled
        let name = ServerName::try_from(self.pin.identity.as_str())
            .map_err(|_| Error::InvalidCertificate(CertificateError::NotValidForName))?;
        leaf.verify_is_valid_for_subject_name(&name)
            .map_err(|_| Error::InvalidCertificate(CertificateError::NotValidForName))?;
        // (4) the SPKI pin, when present
        if let Some(want) = self.pin.spki_sha256 {
            let got = crate::peer_binding::leaf_spki_sha256(end_entity)
                .ok_or(Error::InvalidCertificate(CertificateError::BadEncoding))?;
            verify_slices_are_equal(&got, &want).map_err(|_| {
                Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
            })?;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // SEAM-13 INV-ID-30: console-tls-v1 is TLS 1.3 only
        Err(Error::General("console-tls-v1 is TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &CONSOLE_SIG_ALGS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        CONSOLE_SIG_ALGS.supported_schemes()
    }
}

/// The card's `console-tls-v1` client configuration: TLS 1.3 only, [`CONSOLE_KX_GROUPS`], ALPN
/// [`CONSOLE_CLIENT_ALPN`], no early data, no resumption, no key log, no client certificate (the create is
/// pre-authentication; SEAM-12 E-01), and the server authenticated only by `pin` through [`ConsolePinVerifier`].
///
/// # Errors
/// [`TlsConfigError::Rustls`] if rustls refuses the protocol and provider combination.
pub fn console_client_config(pin: ConsolePin) -> Result<ClientConfig, TlsConfigError> {
    let provider = CryptoProvider {
        kx_groups: CONSOLE_KX_GROUPS.to_vec(),
        signature_verification_algorithms: CONSOLE_SIG_ALGS,
        ..aws_lc_rs::default_provider()
    };
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        // SEAM-13 INV-ID-30: TLS 1.3 only
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsConfigError::Rustls)?
        // the pin replaces the WebPKI CA verifier; verification is never disabled (SEAM-23 INV-CON-13)
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ConsolePinVerifier::new(pin)))
        .with_no_client_auth();
    // SEAM-13 INV-ID-21: never early data; G4: no resumption either
    cfg.enable_early_data = false;
    cfg.resumption = Resumption::disabled();
    cfg.key_log = Arc::new(NoKeyLog);
    cfg.alpn_protocols = vec![CONSOLE_CLIENT_ALPN.to_vec()];
    Ok(cfg)
}

/// The one ALPN of the card's `nvcc/1` channel connection (SEAM-23 §3.8 OD-CON-02: one full-duplex h2 POST).
pub const CONSOLE_CHANNEL_ALPN: &[u8] = b"h2";

/// The card's channel credential: always the stored chain over the key-store signer.
#[derive(Debug)]
struct ChannelCredential(Arc<CertifiedKey>);

impl ResolvesClientCert for ChannelCredential {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The card's `nvcc/1` channel client configuration (SEAM-23 owner ruling R-C9, S1.9 C1b-2): [`console_client_config`]'s
/// profile (TLS 1.3 only, [`CONSOLE_KX_GROUPS`], no early data, no resumption, no key log, the server authenticated only
/// by `pin` through [`ConsolePinVerifier`]) with ALPN exactly [`CONSOLE_CHANNEL_ALPN`] and a client certificate:
/// `chain` is the binding's stored `0x8021` key 9 `[leaf, CA]`, `signer` the `MK` through the key store
/// ([`super::mgmt::KeyStoreTlsKey`]), so the private key never leaves the store (SEAM-13 INV-ID-14).
///
/// # Errors
/// [`TlsConfigError::ChainShape`] for an empty chain; [`TlsConfigError::Rustls`] if rustls refuses the protocol and
/// provider combination.
pub fn console_channel_client_config(
    pin: ConsolePin,
    chain: Vec<CertificateDer<'static>>,
    signer: Arc<dyn SigningKey>,
) -> Result<ClientConfig, TlsConfigError> {
    if chain.is_empty() {
        return Err(TlsConfigError::ChainShape);
    }
    let provider = CryptoProvider {
        kx_groups: CONSOLE_KX_GROUPS.to_vec(),
        signature_verification_algorithms: CONSOLE_SIG_ALGS,
        ..aws_lc_rs::default_provider()
    };
    let credential = ChannelCredential(Arc::new(CertifiedKey::new(chain, signer)));
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        // SEAM-13 INV-ID-30: TLS 1.3 only
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(TlsConfigError::Rustls)?
        // SEAM-23 INV-CON-13: the pin replaces the WebPKI CA verifier; verification is never disabled
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ConsolePinVerifier::new(pin)))
        // SEAM-23 INV-CON-13: mTLS with the card's management credential over MK
        .with_client_cert_resolver(Arc::new(credential));
    // SEAM-13 INV-ID-21: never early data; no resumption across credential generations (§3.8 TLS row)
    cfg.enable_early_data = false;
    cfg.resumption = Resumption::disabled();
    cfg.key_log = Arc::new(NoKeyLog);
    cfg.alpn_protocols = vec![CONSOLE_CHANNEL_ALPN.to_vec()];
    Ok(cfg)
}

/// Whether a console may serve its stored interim self-signed `console.api` leaf `der` again (nv-stx3's SEAM-23 ruling
/// on #1131): [`console_chain_reusable`] with `der` as its own anchor, whose validity webpki checks as the leaf's.
pub fn console_leaf_reusable(
    der: &[u8],
    sans: &[crate::cert::MgmtSan],
    now_s: u64,
    margin_s: u64,
) -> bool {
    console_chain_reusable(der, der, u64::MAX, sans, now_s, margin_s)
}

/// Whether a console may serve its stored `console.api` leaf `leaf` under `anchor` again instead of issuing a new one
/// (nv-stx3's SEAM-23 rulings on #1131 and of 8 November 2026). `true` only when the leaf verifies to `anchor` alone
/// with the checks of [`ConsolePinVerifier`] (ECDSA P-256/P-384, serverAuth), is valid at `now_s` and still at
/// `now_s + margin_s`, and is valid for every name in `sans`, and the anchor too is still valid at `now_s + margin_s`:
/// `anchor_not_after_s` is its notAfter as its issuer returned it ([`crate::cert::ConsoleTlsCert::not_after`];
/// nv-stx7's ruling), because webpki never checks a trust anchor's validity. Anything else, bytes that are no
/// certificate included, is `false`, never an error: the caller then issues a new leaf. The caller still checks the
/// leaf is its stored key's.
pub fn console_chain_reusable(
    leaf: &[u8],
    anchor: &[u8],
    anchor_not_after_s: u64,
    sans: &[crate::cert::MgmtSan],
    now_s: u64,
    margin_s: u64,
) -> bool {
    let (der, anchor_der) = (CertificateDer::from(leaf), CertificateDer::from(anchor));
    let (Ok(anchor), Ok(leaf)) = (
        webpki::anchor_from_trusted_cert(&anchor_der),
        webpki::EndEntityCert::try_from(&der),
    ) else {
        return false;
    };
    let Some(later) = now_s.checked_add(margin_s) else {
        return false;
    };
    if later > anchor_not_after_s {
        return false;
    }
    let valid_at = |s: u64| {
        leaf.verify_for_usage(
            CONSOLE_SIG_ALGS.all,
            core::slice::from_ref(&anchor),
            &[],
            UnixTime::since_unix_epoch(core::time::Duration::from_secs(s)),
            webpki::KeyUsage::required(EKU_SERVER_AUTH),
            None,
            None,
        )
        .is_ok()
    };
    let names = sans.iter().all(|s| {
        let name = match s {
            crate::cert::MgmtSan::Dns(d) => ServerName::try_from(d.as_str()).ok(),
            crate::cert::MgmtSan::Ip(a) => Some(ServerName::IpAddress((*a).into())),
        };
        name.is_some_and(|n| leaf.verify_is_valid_for_subject_name(&n).is_ok())
    });
    valid_at(now_s) && valid_at(later) && names
}
