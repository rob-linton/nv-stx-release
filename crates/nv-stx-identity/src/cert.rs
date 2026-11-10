//! Certificate profiles (SEAM-13 §3.2 `src/cert.rs`, §3.12).
//!
//! This slice (SEAM-13 0.21, WP-D0-05 S2) implements the `mgmt` profile: the chain `[MTK leaf, MK certificate]` that
//! the built-in management host presents on `agent.mgmt` (§3.5 step 4, §3.12 "Certificate profile `mgmt`").
//!
//! * The MK certificate is self-signed by `MK` (CA, pathLen 0, keyCertSign); it only carries `MK`'s public key to the
//!   client, which authenticates it by the `(NodeId, fingerprint)` pin (INV-ID-54), never by validity.
//! * The MTK leaf is a fresh P-256 key per issuance, created in the role key store, and signed by `MK` with
//!   serverAuth only.
//! * Both signatures go through [`ServiceKeyStore::sign`]: no private key leaves the store (INV-ID-14).
//! * The issue time is the caller's trusted time ([`IssueTime`]); nothing here reads a clock.
//!
//! WP-D0-10 slice 1 adds the console's interim self-signed `console.api` leaf ([`issue_console_tls_cert`], §3.13.1
//! `console-tls-v1`), signed through the same store adapter. Since nv-stx3's SEAM-23 ruling of 8 November 2026 the
//! console serves a leaf signed by its own 10-year anchor CA instead ([`issue_console_tls_anchor`],
//! [`issue_console_tls_leaf`]), and cards pin the anchor, so a leaf renewal never changes the pin.
//!
//! Since SEAM-13 0.23 it also holds the service-chain check of §3.15 check 1 for the bed's Unix-domain sessions
//! (§3.15a "Symmetric bed checks"): [`verify_chain_to_bundle`] verifies a peer's HELLO `service_cert_chain` to the
//! anchors of a trust-bundle PEM ([`trust_anchors`]) through `rustls-webpki`, with no first-party ASN.1 parsing.
//!
//! WP-D0-09 slice 2a adds [`enroll`]: the enrollment CSR a card sends in its device-authorization create (SEAM-13
//! §3.6 `csr` row), built over the same store adapter and verified by [`verify_enrollment_csr`].
//!
//! WP-D0-09 slice 3 (PR 3a) adds [`credential`]: the console's device-management CA ([`issue_device_mgmt_ca`]), the
//! management credential it issues over the card's `MK` ([`issue_mgmt_credential`], §3.6 "Management credential
//! profile") and the card-side check of a delivered chain ([`check_mgmt_credential`]), plus SEAM-23 §3.4.4's
//! [`redeem_digest`] beside the request digest.
//!
//! [`dev_root`] is the development root of SEAM-13 OD-ID-17 (c): a card-local CA created at development-mode entry
//! that issues `dev-<id>` leaves against a proof of possession of a bare P-256 key, with no CSR (INV-ID-32 unchanged).

use core::fmt;
use std::net::IpAddr;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData, SanType,
    SerialNumber, SignatureAlgorithm, SigningKey,
};
use rustls::pki_types::SignatureVerificationAlgorithm;
use rustls::pki_types::pem::PemObject;
/// The certificate, trust-anchor and time types of [`verify_chain_to_bundle`], re-exported so a consumer (the storage
/// acceptor) names them through this crate.
pub use rustls::pki_types::{CertificateDer, TrustAnchor, UnixTime};
/// The extended-key-usage requirement of [`verify_chain_to_bundle`]: `KeyUsage::server_auth()` for an acceptor's leaf,
/// `KeyUsage::client_auth()` for an initiator's.
pub use webpki::KeyUsage;

use crate::evidence::IdCode;
use crate::keystore::{KeyStoreError, ServiceKeyStore};
use nv_stx_types::id::{ConsoleId, NodeId};

/// The bed's scratch PKI (test tooling; feature `bed-test-pki`, enabled only from `[dev-dependencies]`).
#[cfg(feature = "bed-test-pki")]
pub mod bed_pki;

/// The development root (SEAM-13 OD-ID-17 (c)): product code, no feature gate.
pub mod dev_root;

/// The enrollment CSR (SEAM-13 §3.6 `csr` row; SEAM-23 §3.4.2): its builder, its verifier and the nv-stx OIDs.
pub mod enroll;
pub use enroll::{
    ENROLL_REQUEST_DIGEST, NVSTX_OID_ROOT, enroll_request_digest, enrollment_csr,
    enrollment_csr_spki, redeem_digest, renew_digest, renew_operation_key, verify_enrollment_csr,
};

/// The card management credential (SEAM-13 §3.6 profile; SEAM-23 §3.4.4): the console's device-management CA, the
/// credential it issues over `MK`, and the card-side check.
pub mod credential;
pub use credential::{
    CREDENTIAL_SIG_ALG, CredentialRefusal, CredentialRequest, MGMT_CREDENTIAL_TTL_S,
    MgmtCredential, MgmtCredentialFacts, check_mgmt_credential, issue_device_mgmt_ca,
    issue_mgmt_credential, mgmt_credential_uri, mgmt_credential_validity,
};

/// Certificate-signature algorithms a service chain may use: ECDSA P-256 and P-384 on aws-lc-rs only, as the KMS
/// profile lists them (`tls.rs`).
static CHAIN_SIG_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    webpki::aws_lc_rs::ECDSA_P256_SHA256,
    webpki::aws_lc_rs::ECDSA_P384_SHA384,
];

/// Every certificate of a PEM document, in order (other PEM sections are skipped). An unreadable PEM section, or a
/// document with no certificate, is `ID_CERT_CHAIN_INVALID`.
///
/// # Errors
/// [`IdCode::CertChainInvalid`].
pub fn pem_certificates(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, IdCode> {
    let mut out = Vec::new();
    for c in CertificateDer::pem_slice_iter(pem) {
        out.push(c.map_err(|_| IdCode::CertChainInvalid)?);
    }
    if out.is_empty() {
        return Err(IdCode::CertChainInvalid);
    }
    Ok(out)
}

/// The trust anchors of a trust-bundle PEM (`identity.files.trust_bundle`, §3.15a): every certificate, each through
/// `webpki::anchor_from_trusted_cert`. An empty bundle, an unparseable PEM or a certificate webpki cannot read as an
/// anchor is `ID_CERT_CHAIN_INVALID`.
///
/// # Errors
/// [`IdCode::CertChainInvalid`].
pub fn trust_anchors(bundle_pem: &[u8]) -> Result<Vec<TrustAnchor<'static>>, IdCode> {
    let certs = pem_certificates(bundle_pem)?;
    let mut out = Vec::with_capacity(certs.len());
    for c in &certs {
        let a = webpki::anchor_from_trusted_cert(c).map_err(|_| IdCode::CertChainInvalid)?;
        out.push(a.to_owned());
    }
    Ok(out)
}

/// §3.15 check 1 for a Unix-domain HELLO (§3.15a "Symmetric bed checks", 0.23): `chain` (leaf first, then
/// intermediates, as HELLO field 20 carries it) verifies to one of `anchors` at `now`, with `usage` required of the leaf
/// (serverAuth for an acceptor, clientAuth for an initiator), ECDSA P-256/P-384 signatures only. Returns the leaf.
///
/// `now` is the caller's: production passes SEAM-06 trusted time; only a `bed-file-identity` build may pass the system
/// clock (§3.15a "Bed system clock"). Nothing here reads a clock, and no revocation is checked (a bed has no feed).
///
/// # Errors
/// [`IdCode::CertChainInvalid`] for every failure: an empty chain, no anchors, an unparseable leaf, an unknown issuer,
/// an expired or not-yet-valid certificate, a missing extended key usage or a bad signature.
pub fn verify_chain_to_bundle<'a>(
    chain: &'a [CertificateDer<'a>],
    anchors: &[TrustAnchor<'_>],
    now: UnixTime,
    usage: KeyUsage,
) -> Result<CertificateDer<'a>, IdCode> {
    // SEAM-13 INV-ID-57: a peer's chain is verified to this side's own trust bundle before its decision is read
    let (leaf, intermediates) = chain.split_first().ok_or(IdCode::CertChainInvalid)?;
    if anchors.is_empty() {
        return Err(IdCode::CertChainInvalid);
    }
    let ee = webpki::EndEntityCert::try_from(leaf).map_err(|_| IdCode::CertChainInvalid)?;
    ee.verify_for_usage(
        CHAIN_SIG_ALGS,
        anchors,
        intermediates,
        now,
        usage,
        None,
        None,
    )
    .map_err(|_| IdCode::CertChainInvalid)?;
    Ok(leaf.clone())
}

/// The MTK leaf's lifetime: `notAfter` = issue + 30 days (SEAM-13 §3.12 profile `mgmt`).
pub const MGMT_LEAF_LIFETIME_S: u64 = 30 * 86_400;

/// The validity skew: `notBefore` = issue − 300 s (SEAM-13 §3.12, as the `svc` profile).
pub const SKEW_S: u64 = 300;

/// The MK certificate's `notAfter`, 9999-12-31T23:59:59Z (RFC 5280 §4.1.2.5): `MK` is authenticated by the pin, never
/// by validity (SEAM-13 §3.12 profile `mgmt`).
pub const MK_CERT_NOT_AFTER_UNIX_S: u64 = 253_402_300_799;

/// DER prefix of an ECDSA P-256 SubjectPublicKeyInfo (`id-ecPublicKey`, `prime256v1`, then the BIT STRING header of a
/// 65-byte uncompressed point), the only form `ServiceKeyStore` produces.
pub(crate) const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Length of a P-256 SubjectPublicKeyInfo DER: the prefix plus the 65-byte point.
pub const P256_SPKI_LEN: usize = 91;

/// Seconds since the Unix epoch, from the caller's trusted clock (SEAM-06 `TrustedClock`). The agent refuses to issue
/// on an untrusted clock: a card that boots a year behind would otherwise issue a leaf every client rejects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct IssueTime(pub u64);

/// A subject alternative name of the MTK leaf: the `agent.mgmt` binding's DNS names and addresses (SEAM-12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MgmtSan {
    /// A DNS name.
    Dns(String),
    /// An IP address.
    Ip(IpAddr),
}

/// The issued `mgmt` chain.
#[derive(Clone)]
pub struct MgmtChain {
    /// `[MTK leaf, MK certificate]`, exactly as the server presents it.
    pub chain: Vec<CertificateDer<'static>>,
    /// The key-store name of this issuance's `MTK`.
    pub mtk_name: String,
    /// The leaf's `notAfter`, Unix seconds.
    pub not_after: u64,
}

impl fmt::Debug for MgmtChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MgmtChain")
            .field("certificates", &self.chain.len())
            .field("mtk_name", &self.mtk_name)
            .field("not_after", &self.not_after)
            .finish()
    }
}

/// Why a certificate could not be issued.
#[derive(Debug)]
#[non_exhaustive]
pub enum CertError {
    /// The key store refused or failed (an existing `MTK` name is `KeyStore(Exists)`: one key per issuance).
    KeyStore(KeyStoreError),
    /// A key-store public key is not the P-256 SubjectPublicKeyInfo this profile signs with.
    BadSpki,
    /// The issue time is outside what the profile can encode.
    TimeOutOfRange,
    /// The certificate encoder refused the parameters (the message only, never key material).
    Encode(String),
    /// The CSPRNG failed while drawing a serial.
    Random,
    /// The issuing key and the subject key are one key: a console leaf over its anchor's key would make the TLS key a
    /// CA key for the pin (nv-stx7's condition on [`issue_console_tls_leaf`]).
    SameKey,
}

impl fmt::Display for CertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CertError::KeyStore(e) => write!(f, "key store: {e}"),
            CertError::BadSpki => {
                f.write_str("key store public key is not a P-256 SubjectPublicKeyInfo")
            }
            CertError::TimeOutOfRange => f.write_str("issue time outside the encodable range"),
            CertError::Encode(m) => write!(f, "certificate encoding: {m}"),
            CertError::Random => f.write_str("system CSPRNG failed"),
            CertError::SameKey => {
                f.write_str("the issuing key and the subject key are the same key")
            }
        }
    }
}

impl std::error::Error for CertError {}

impl From<KeyStoreError> for CertError {
    fn from(e: KeyStoreError) -> Self {
        CertError::KeyStore(e)
    }
}

/// The content octets of a DER certificate's `serialNumber` (RFC 5280 §4.1.2.2): the INTEGER after the optional `[0]`
/// version of the TBSCertificate, 1 to 20 octets. `None` for anything else. It is what a ring envelope names as its
/// recipient leaf (§3.19 rule 2) and a service decision's key 34 `cert_serial`.
pub fn leaf_serial(cert_der: &[u8]) -> Option<Vec<u8>> {
    /// One DER TLV: (tag, content, rest), definite lengths of at most 4 octets.
    fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, b) = b.split_first()?;
        let (&l0, b) = b.split_first()?;
        let (len, b) = if l0 < 0x80 {
            (usize::from(l0), b)
        } else {
            let n = usize::from(l0 & 0x7f);
            if n == 0 || n > 4 {
                return None;
            }
            let (lb, b) = b.split_at_checked(n)?;
            (lb.iter().fold(0usize, |a, x| (a << 8) | usize::from(*x)), b)
        };
        let (content, rest) = b.split_at_checked(len)?;
        Some((tag, content, rest))
    }
    let (0x30, cert, _) = tlv(cert_der)? else {
        return None;
    };
    let (0x30, tbs, _) = tlv(cert)? else {
        return None;
    };
    let (mut tag, mut content, rest) = tlv(tbs)?;
    if tag == 0xA0 {
        (tag, content, _) = tlv(rest)?;
    }
    (tag == 0x02 && (1..=20).contains(&content.len())).then(|| content.to_vec())
}

/// The 65-byte uncompressed point of a P-256 SubjectPublicKeyInfo, or `BadSpki`.
pub(crate) fn p256_point(spki: &[u8]) -> Result<&[u8], CertError> {
    if spki.len() != P256_SPKI_LEN || spki[..P256_SPKI_PREFIX.len()] != P256_SPKI_PREFIX {
        return Err(CertError::BadSpki);
    }
    Ok(&spki[P256_SPKI_PREFIX.len()..])
}

/// A P-256 public key, as rcgen's `PublicKeyData` (the MTK leaf's subject key).
struct P256Public {
    point: Vec<u8>,
}

impl PublicKeyData for P256Public {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

/// rcgen's `SigningKey` over a key in a [`ServiceKeyStore`]: every signature is `ServiceKeyStore::sign` (ECDSA P-256
/// SHA-256, ASN.1 DER), so the private key never leaves the store (SEAM-13 INV-ID-14).
struct KeyStoreSigner<'a, S: ServiceKeyStore + ?Sized> {
    store: &'a S,
    name: &'a str,
    point: Vec<u8>,
}

impl<'a, S: ServiceKeyStore + ?Sized> KeyStoreSigner<'a, S> {
    fn new(store: &'a S, name: &'a str) -> Result<Self, CertError> {
        let spki = store.public_key_spki(name)?;
        let point = p256_point(&spki)?.to_vec();
        let signer = Self { store, name, point };
        // The SPKI rcgen writes into the certificate must be the store's own bytes, or the client's fingerprint (over
        // the store's SPKI at activation) would never match. P-256 SPKI DER is unique; this makes a mismatch an
        // issue-time error, never a pin failure at the client.
        if signer.subject_public_key_info() != spki {
            return Err(CertError::BadSpki);
        }
        Ok(signer)
    }
}

impl<S: ServiceKeyStore + ?Sized> PublicKeyData for KeyStoreSigner<'_, S> {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

impl<S: ServiceKeyStore + ?Sized> SigningKey for KeyStoreSigner<'_, S> {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        // SEAM-13 INV-ID-14: the store signs; no private key bytes cross this boundary.
        self.store
            .sign(self.name, msg)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

/// A 16-byte serial with the top bit cleared (SEAM-13 §3.12).
fn serial() -> Result<SerialNumber, CertError> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 16];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| CertError::Random)?;
    b[0] &= 0x7f;
    // A leading zero byte would make the DER INTEGER shorter than 16 bytes; keep it 16 with a non-zero first byte.
    if b[0] == 0 {
        b[0] = 0x01;
    }
    Ok(SerialNumber::from_slice(&b))
}

/// Sets `p`'s validity to `[not_before, not_after]`, Unix seconds. rcgen's date type comes from the `time` crate, which
/// SEAM-01's deny wrappers confine to rcgen's chain, so it is reached through `date_time_ymd` and never named here.
fn set_validity(
    p: &mut CertificateParams,
    not_before: u64,
    not_after: u64,
) -> Result<(), CertError> {
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    let since = |secs: u64| {
        Duration::from_secs(secs)
            .try_into()
            .ok()
            .and_then(|d| epoch.checked_add(d))
            .ok_or(CertError::TimeOutOfRange)
    };
    p.not_before = since(not_before)?;
    p.not_after = since(not_after)?;
    Ok(())
}

fn node_text(node_id: &NodeId) -> String {
    node_id.to_text()
}

/// The MK certificate's parameters (SEAM-13 §3.12 profile `mgmt`, MK column).
fn mk_params(node_id: &NodeId, now: IssueTime) -> Result<CertificateParams, CertError> {
    let not_before = now.0.checked_sub(SKEW_S).ok_or(CertError::TimeOutOfRange)?;
    let mut p = CertificateParams::default();
    set_validity(&mut p, not_before, MK_CERT_NOT_AFTER_UNIX_S)?;
    p.serial_number = Some(serial()?);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("mk.{}", node_text(node_id)));
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    p.extended_key_usages = Vec::new();
    p.key_identifier_method = KeyIdMethod::Sha256;
    Ok(p)
}

/// The MTK leaf's parameters (SEAM-13 §3.12 profile `mgmt`, leaf column).
fn leaf_params(
    node_id: &NodeId,
    sans: &[MgmtSan],
    now: IssueTime,
) -> Result<(CertificateParams, u64), CertError> {
    let not_before = now.0.checked_sub(SKEW_S).ok_or(CertError::TimeOutOfRange)?;
    let not_after = now
        .0
        .checked_add(MGMT_LEAF_LIFETIME_S)
        .ok_or(CertError::TimeOutOfRange)?;
    let mut p = CertificateParams::default();
    set_validity(&mut p, not_before, not_after)?;
    p.serial_number = Some(serial()?);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("mgmt.{}", node_text(node_id)));
    p.distinguished_name = dn;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    // SEAM-13 INV-ID-54: the leaf is a server certificate only.
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    p.use_authority_key_identifier_extension = true;
    p.key_identifier_method = KeyIdMethod::Sha256;
    let mut out = Vec::with_capacity(sans.len());
    for s in sans {
        out.push(match s {
            MgmtSan::Dns(d) => SanType::DnsName(
                d.clone()
                    .try_into()
                    .map_err(|e: rcgen::Error| CertError::Encode(e.to_string()))?,
            ),
            MgmtSan::Ip(a) => SanType::IpAddress(*a),
        });
    }
    p.subject_alt_names = out;
    Ok((p, not_after))
}

/// Issues the `mgmt` chain (SEAM-13 §3.5 step 4, §3.12): creates a fresh `MTK` under `mtk_name` in `store` (an existing
/// name is `KeyStore(Exists)`, so every issuance has its own key), then signs the MK certificate and the MTK leaf with
/// `mk_name`. Returns `[MTK leaf, MK certificate]`.
///
/// # Errors
/// [`CertError`]; nothing is returned on any failure. A failure after `MTK` was created leaves that unused key in the
/// store, and its name stays taken.
pub fn issue_mgmt_chain<S: ServiceKeyStore + ?Sized>(
    store: &S,
    mk_name: &str,
    mtk_name: &str,
    node_id: &NodeId,
    sans: &[MgmtSan],
    now: IssueTime,
) -> Result<MgmtChain, CertError> {
    let mk = KeyStoreSigner::new(store, mk_name)?;
    let mk_p = mk_params(node_id, now)?;
    let (leaf_p, not_after) = leaf_params(node_id, sans, now)?;
    // SEAM-13 INV-ID-14: MTK is generated inside the store and only its public key comes out.
    let mtk_spki = store.generate(mtk_name)?;
    let mtk = P256Public {
        point: p256_point(&mtk_spki)?.to_vec(),
    };
    let mk_cert = mk_p
        .self_signed(&mk)
        .map_err(|e| CertError::Encode(e.to_string()))?;
    let issuer = Issuer::from_params(&mk_p, &mk);
    let leaf = leaf_p
        .signed_by(&mtk, &issuer)
        .map_err(|e| CertError::Encode(e.to_string()))?;
    Ok(MgmtChain {
        chain: vec![leaf.into(), mk_cert.into()],
        mtk_name: mtk_name.to_owned(),
        not_after,
    })
}

/// The `console.api` server certificate of a single-replica console (SEAM-13 §3.13.1 `console-tls-v1`; WP-D0-10
/// slice 1). Interim: the profile's server certificate is the logical console identity from an enterprise or public CA
/// (ADMIN §1.3 L68); until that issuance exists, a console without one presents this self-signed leaf, which a client
/// trusts only as an explicitly pinned anchor (never through an OS store).
#[derive(Clone)]
pub struct ConsoleTlsCert {
    /// The self-signed leaf, the whole chain the server presents.
    pub cert: CertificateDer<'static>,
    /// Its `notAfter`, Unix seconds.
    pub not_after: u64,
}

impl fmt::Debug for ConsoleTlsCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsoleTlsCert")
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// Issues the interim [`ConsoleTlsCert`] for `console_id` over the existing store key `key_name` (the console creates
/// it once with [`ServiceKeyStore::generate`]): `CN=console.<cs_…>`, not a CA, digitalSignature, serverAuth only,
/// `sans` as subject alternative names, validity issue − 300 s to issue + 30 days (the `mgmt` leaf's lifetime) on the
/// caller's clock. The signature is the store's (INV-ID-14).
///
/// # Errors
/// [`CertError`]; nothing is returned on any failure.
pub fn issue_console_tls_cert<S: ServiceKeyStore + ?Sized>(
    store: &S,
    key_name: &str,
    console_id: &ConsoleId,
    sans: &[MgmtSan],
    now: IssueTime,
) -> Result<ConsoleTlsCert, CertError> {
    let key = KeyStoreSigner::new(store, key_name)?;
    let not_before = now.0.checked_sub(SKEW_S).ok_or(CertError::TimeOutOfRange)?;
    let not_after = now
        .0
        .checked_add(MGMT_LEAF_LIFETIME_S)
        .ok_or(CertError::TimeOutOfRange)?;
    let mut p = CertificateParams::default();
    set_validity(&mut p, not_before, not_after)?;
    p.serial_number = Some(serial()?);
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        format!("console.{}", console_id.to_text()),
    );
    p.distinguished_name = dn;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    p.key_identifier_method = KeyIdMethod::Sha256;
    let mut out = Vec::with_capacity(sans.len());
    for s in sans {
        out.push(match s {
            MgmtSan::Dns(d) => SanType::DnsName(
                d.clone()
                    .try_into()
                    .map_err(|e: rcgen::Error| CertError::Encode(e.to_string()))?,
            ),
            MgmtSan::Ip(a) => SanType::IpAddress(*a),
        });
    }
    p.subject_alt_names = out;
    // SEAM-13 INV-ID-14: the store signs; its private key never leaves it.
    let cert = p
        .self_signed(&key)
        .map_err(|e| CertError::Encode(e.to_string()))?;
    Ok(ConsoleTlsCert {
        cert: cert.into(),
        not_after,
    })
}

/// The console TLS anchor's lifetime: `notAfter` = issue + 3 650 days (nv-stx3's SEAM-23 ruling of 8 November 2026).
/// Cards pin the anchor, never the leaf, so the 30-day leaf renews under it with no card change.
pub const CONSOLE_ANCHOR_LIFETIME_S: u64 = 3_650 * 86_400;

/// The anchor's subject: distinct from the leaf's `console.<cs_…>`, so the leaf is never self-issued.
fn console_anchor_params(console_id: &ConsoleId) -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        format!("console-anchor.{}", console_id.to_text()),
    );
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    p.extended_key_usages = Vec::new();
    p.key_identifier_method = KeyIdMethod::Sha256;
    p
}

/// Issues the console's TLS anchor (nv-stx3's SEAM-23 ruling of 8 November 2026): a self-signed CA over the existing
/// store key `anchor_key` (generated once, beside `console-tls`), `CN=console-anchor.<cs_…>`, basicConstraints CA with
/// pathLen 0, keyCertSign only, validity issue − [`SKEW_S`] (the backdate of every issuer here) to issue +
/// [`CONSOLE_ANCHOR_LIFETIME_S`]. A card pins the
/// SHA-256 of this DER (`expected_trust.ca_sha256`); the console presents it after every leaf
/// [`issue_console_tls_leaf`] signs. The signature is the store's (INV-ID-14).
///
/// # Errors
/// [`CertError`]; nothing is returned on any failure.
pub fn issue_console_tls_anchor<S: ServiceKeyStore + ?Sized>(
    store: &S,
    anchor_key: &str,
    console_id: &ConsoleId,
    now: IssueTime,
) -> Result<ConsoleTlsCert, CertError> {
    let key = KeyStoreSigner::new(store, anchor_key)?;
    let not_before = now.0.checked_sub(SKEW_S).ok_or(CertError::TimeOutOfRange)?;
    let not_after = now
        .0
        .checked_add(CONSOLE_ANCHOR_LIFETIME_S)
        .ok_or(CertError::TimeOutOfRange)?;
    let mut p = console_anchor_params(console_id);
    set_validity(&mut p, not_before, not_after)?;
    p.serial_number = Some(serial()?);
    let cert = p
        .self_signed(&key)
        .map_err(|e| CertError::Encode(e.to_string()))?;
    Ok(ConsoleTlsCert {
        cert: cert.into(),
        not_after,
    })
}

/// Issues the console's `console.api` leaf over the store key `leaf_key`, signed by the anchor key `anchor_key` of
/// [`issue_console_tls_anchor`] for the same `console_id`: the [`issue_console_tls_cert`] profile (`CN=console.<cs_…>`,
/// not a CA, digitalSignature, serverAuth only, `sans`, issue − 300 s to issue + 30 days), with the anchor as issuer
/// and an authority key identifier. Both signatures are the store's (INV-ID-14); `leaf_key` only lends its public key.
/// The notBefore backdate is [`SKEW_S`], as every issuer here.
///
/// # Errors
/// [`CertError`]; nothing is returned on any failure. [`CertError::SameKey`] before anything is signed when `leaf_key`
/// is `anchor_key` or has its public key (the TLS key must never be the anchor's CA key).
pub fn issue_console_tls_leaf<S: ServiceKeyStore + ?Sized>(
    store: &S,
    anchor_key: &str,
    leaf_key: &str,
    console_id: &ConsoleId,
    sans: &[MgmtSan],
    now: IssueTime,
) -> Result<ConsoleTlsCert, CertError> {
    let anchor = KeyStoreSigner::new(store, anchor_key)?;
    let leaf_spki = store.public_key_spki(leaf_key)?;
    if anchor_key == leaf_key || leaf_spki == anchor.subject_public_key_info() {
        return Err(CertError::SameKey);
    }
    let leaf = P256Public {
        point: p256_point(&leaf_spki)?.to_vec(),
    };
    let not_before = now.0.checked_sub(SKEW_S).ok_or(CertError::TimeOutOfRange)?;
    let not_after = now
        .0
        .checked_add(MGMT_LEAF_LIFETIME_S)
        .ok_or(CertError::TimeOutOfRange)?;
    let mut p = CertificateParams::default();
    set_validity(&mut p, not_before, not_after)?;
    p.serial_number = Some(serial()?);
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        format!("console.{}", console_id.to_text()),
    );
    p.distinguished_name = dn;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    p.use_authority_key_identifier_extension = true;
    p.key_identifier_method = KeyIdMethod::Sha256;
    let mut out = Vec::with_capacity(sans.len());
    for s in sans {
        out.push(match s {
            MgmtSan::Dns(d) => SanType::DnsName(
                d.clone()
                    .try_into()
                    .map_err(|e: rcgen::Error| CertError::Encode(e.to_string()))?,
            ),
            MgmtSan::Ip(a) => SanType::IpAddress(*a),
        });
    }
    p.subject_alt_names = out;
    let anchor_p = console_anchor_params(console_id);
    let issuer = Issuer::from_params(&anchor_p, &anchor);
    let cert = p
        .signed_by(&leaf, &issuer)
        .map_err(|e| CertError::Encode(e.to_string()))?;
    Ok(ConsoleTlsCert {
        cert: cert.into(),
        not_after,
    })
}
