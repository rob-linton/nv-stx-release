//! The card management credential (SEAM-13 §3.6 "Management credential profile"; SEAM-23 §3.4.4 success body;
//! nv-stx3's owner ruling of 7 November 2026 for WP-D0-09 slice 3, PR 3a): the console's device-management CA, the
//! credential it issues over the card's `MK`, and the card-side check of a delivered chain.
//!
//! Profile:
//! * **CA** ([`issue_device_mgmt_ca`]): self-signed by the console's device-management CA key (P-256, created and kept
//!   in the console's key store, never exported), `CN=device-mgmt-ca.<cs_…>`, basicConstraints CA:true pathLen 0,
//!   keyUsage keyCertSign, SKI SHA-256; validity issue − 300 s to 9999-12-31T23:59:59Z. The card trusts it on first use
//!   over the pinned console TLS (SEAM-23 OQ-12 ruling), never by its validity.
//! * **Leaf** ([`issue_mgmt_credential`]): the subject key is the card's `MK` SPKI from its enrollment CSR (no new key,
//!   the credential is key-bound), an empty subject, exactly one SAN URI [`mgmt_credential_uri`] (critical, as RFC 5280
//!   §4.2.1.6 requires with an empty subject), basicConstraints CA:false, keyUsage digitalSignature, EKU clientAuth
//!   only, AKI, a 16-byte serial; validity issue to issue + [`MGMT_CREDENTIAL_TTL_S`] (`identity.credential.mgmt_ttl_s`,
//!   7 d) on the caller's clock.
//! * Every signature is the key store's ([`super::KeyStoreSigner`]): no private key leaves it (INV-ID-14).
//!
//! The check ([`check_mgmt_credential`]) is the card's (SEAM-23 §3.4.4 "Card checks on a success body"; the slice-3
//! plan's §4 steps 5 and 6); the issuer runs it on its own output before returning, so the console never delivers a
//! chain the card's check refuses. It parses no ASN.1 itself: webpki verifies the chain and reads the SPKI, the URIs
//! and, through its expiry error, the leaf's `notAfter`.
//!
//! **Time.** The issuer takes the caller's clock (the console has no SEAM-06 trusted time yet) and the check the card's
//! wall clock (OQ-14 ruling). The check refuses a leaf past its `notAfter` and accepts one whose `notBefore` is still
//! ahead of the card's clock, once the chain verifies at that `notBefore`: a card clock behind the console's is not a
//! refusal (§4 step 6 checks `notAfter` only).

use core::fmt;
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyUsagePurpose, SanType,
};
use rustls::pki_types::SignatureVerificationAlgorithm;

use super::{
    CertError, CertificateDer, IssueTime, KeyStoreSigner, MK_CERT_NOT_AFTER_UNIX_S, P256Public,
    SKEW_S, UnixTime, p256_point, serial, set_validity,
};
use crate::evidence::IdCode;
use crate::keystore::ServiceKeyStore;
use nv_stx_types::id::{ConsoleId, NodeId};

/// The credential's lifetime: `notAfter` = issue + 7 days (SEAM-13 §3.25 `identity.credential.mgmt_ttl_s` default).
pub const MGMT_CREDENTIAL_TTL_S: u64 = 604_800;

/// The scheme and authority of the credential's SAN URI (SEAM-13 §3.6).
pub const MGMT_CREDENTIAL_URI_PREFIX: &str = "nvstx://mgmt/console/";

/// The `alg` name of the credential's signature (SEAM-23 §3.4.4 `alg.credential_sig`, INV-CON-48): ECDSA P-256
/// SHA-256, the only algorithm this profile issues or accepts.
pub const CREDENTIAL_SIG_ALG: &str = "ecdsa-p256-sha256";

/// The longest `console_identity` the SAN carries (a DNS name's 253 bytes).
pub const MAX_CONSOLE_IDENTITY: usize = 253;

/// The chain's only signature algorithm: ECDSA P-256 SHA-256.
static SIG_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[webpki::aws_lc_rs::ECDSA_P256_SHA256];

/// `id-kp-clientAuth` (1.3.6.1.5.5.7.3.2), DER OID content.
const EKU_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// A `console_identity` the SAN URI can carry as one path segment: 1-253 bytes of printable ASCII with no `/`, `?`,
/// `#` or `%` (a DNS name or an IP address text, SEAM-23 §3.1).
fn identity_ok(console_identity: &str) -> bool {
    (1..=MAX_CONSOLE_IDENTITY).contains(&console_identity.len())
        && console_identity
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'?' | b'#' | b'%'))
}

/// Everything of the SAN URI before the binding generation.
fn uri_prefix(console_identity: &str, node_id: &NodeId) -> String {
    format!(
        "{MGMT_CREDENTIAL_URI_PREFIX}{console_identity}/node/{}/binding/",
        node_id.to_text()
    )
}

/// The credential's one SAN URI (SEAM-13 §3.6):
/// `nvstx://mgmt/console/<console_identity>/node/<node_id>/binding/<binding_generation>`, the generation in decimal.
#[must_use]
pub fn mgmt_credential_uri(
    console_identity: &str,
    node_id: &NodeId,
    binding_generation: u64,
) -> String {
    format!(
        "{}{binding_generation}",
        uri_prefix(console_identity, node_id)
    )
}

/// The CA's parameters without validity or serial: what the leaf's issuer name and authority key identifier come from.
fn ca_params(console_id: &ConsoleId) -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        format!("device-mgmt-ca.{}", console_id.to_text()),
    );
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    p.extended_key_usages = Vec::new();
    p.key_identifier_method = KeyIdMethod::Sha256;
    p
}

/// Issues the console's device-management CA certificate (module doc, "CA") over the existing store key `ca_key` (the
/// console creates it once with [`ServiceKeyStore::generate`]). The signature is the store's (INV-ID-14).
///
/// # Errors
/// [`CertError`]; nothing is returned on any failure.
pub fn issue_device_mgmt_ca<S: ServiceKeyStore + ?Sized>(
    store: &S,
    ca_key: &str,
    console_id: &ConsoleId,
    now: IssueTime,
) -> Result<CertificateDer<'static>, CertError> {
    let key = KeyStoreSigner::new(store, ca_key)?;
    let not_before = now.0.checked_sub(SKEW_S).ok_or(CertError::TimeOutOfRange)?;
    let mut p = ca_params(console_id);
    set_validity(&mut p, not_before, MK_CERT_NOT_AFTER_UNIX_S)?;
    p.serial_number = Some(serial()?);
    // SEAM-13 INV-ID-14: the store signs; the CA private key never leaves it
    let cert = p
        .self_signed(&key)
        .map_err(|e| CertError::Encode(e.to_string()))?;
    Ok(cert.into())
}

/// What one credential is issued for: the card's key and its binding.
#[derive(Clone, Copy, Debug)]
pub struct CredentialRequest<'a> {
    /// The card's `MK` SubjectPublicKeyInfo (P-256 DER), the key its enrollment CSR proved.
    pub mk_spki: &'a [u8],
    /// The console's logical identity (SEAM-23 §3.1), the SAN's `console` segment.
    pub console_identity: &'a str,
    /// The card.
    pub node_id: &'a NodeId,
    /// The binding generation the console accepted (the card's reservation g, SEAM-23 §3.4.2); at least 1.
    pub binding_generation: u64,
}

/// An issued management credential.
#[derive(Clone)]
pub struct MgmtCredential {
    /// `[leaf, device-management CA]`, the order SEAM-23 §3.4.4's `credential_chain_der_b64` carries.
    pub chain: Vec<CertificateDer<'static>>,
    /// The leaf's `notAfter`, Unix seconds.
    pub not_after: u64,
    /// SHA-256 of the leaf's DER.
    pub leaf_sha256: [u8; 32],
}

impl fmt::Debug for MgmtCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MgmtCredential")
            .field("certificates", &self.chain.len())
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// Issues the card management credential (module doc, "Leaf") for `request`, signed by `ca_key` in `store`, and returns
/// `[leaf, ca_cert]`. `ca_cert` is the certificate [`issue_device_mgmt_ca`] issued over `ca_key` for `console_id`. The
/// result has passed [`check_mgmt_credential`] at `now`.
///
/// # Errors
/// [`CertError`]: `BadSpki` when `mk_spki` is not a P-256 SubjectPublicKeyInfo; `Encode` for a generation of 0, a
/// `console_identity` the URI cannot carry, an encoder failure, or a result the card-side check refuses (for example a
/// `ca_cert` that is not `ca_key`'s for `console_id`); the store's errors. Nothing is returned on any failure.
pub fn issue_mgmt_credential<S: ServiceKeyStore + ?Sized>(
    store: &S,
    ca_key: &str,
    ca_cert: &CertificateDer<'_>,
    console_id: &ConsoleId,
    request: &CredentialRequest<'_>,
    now: IssueTime,
) -> Result<MgmtCredential, CertError> {
    if request.binding_generation == 0 || !identity_ok(request.console_identity) {
        return Err(CertError::Encode(
            "the credential request is outside the profile".into(),
        ));
    }
    // SEAM-13 INV-ID-15: the credential is key-bound to MK (§3.6); no new key is made
    let subject = P256Public {
        point: p256_point(request.mk_spki)?.to_vec(),
    };
    let ca = KeyStoreSigner::new(store, ca_key)?;
    let not_after = now
        .0
        .checked_add(MGMT_CREDENTIAL_TTL_S)
        .ok_or(CertError::TimeOutOfRange)?;
    let mut p = CertificateParams::default();
    set_validity(&mut p, now.0, not_after)?;
    p.serial_number = Some(serial()?);
    p.distinguished_name = DistinguishedName::new();
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    // the card's client certificate on the channel route (SEAM-13 §3.13.1), never a server certificate
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    p.use_authority_key_identifier_extension = true;
    p.key_identifier_method = KeyIdMethod::Sha256;
    let uri = mgmt_credential_uri(
        request.console_identity,
        request.node_id,
        request.binding_generation,
    );
    p.subject_alt_names = vec![SanType::URI(
        uri.try_into()
            .map_err(|e: rcgen::Error| CertError::Encode(e.to_string()))?,
    )];
    let ca_p = ca_params(console_id);
    let issuer = Issuer::from_params(&ca_p, &ca);
    // SEAM-13 INV-ID-14: the CA key signs inside the store
    let leaf = p
        .signed_by(&subject, &issuer)
        .map_err(|e| CertError::Encode(e.to_string()))?;
    let chain = vec![CertificateDer::from(leaf), ca_cert.clone().into_owned()];
    // the console never delivers a chain the card's own check refuses
    let facts = check_mgmt_credential(
        &chain,
        request.mk_spki,
        request.console_identity,
        request.node_id,
        request.binding_generation,
        now.0,
    )
    .map_err(|r| {
        CertError::Encode(format!(
            "the issued credential fails the card-side check ({})",
            r.code()
        ))
    })?;
    if facts.not_after != not_after {
        return Err(CertError::Encode(
            "the issued credential's notAfter is not the profile's".into(),
        ));
    }
    Ok(MgmtCredential {
        chain,
        not_after,
        leaf_sha256: facts.leaf_sha256,
    })
}

/// What a checked credential tells the card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MgmtCredentialFacts {
    /// The leaf's `notAfter`, Unix seconds (0x8021 key 10; the success body's `credential_not_after` must equal it).
    pub not_after: u64,
    /// SHA-256 of the leaf's DER (the activation audit's `leaf_sha256`).
    pub leaf_sha256: [u8; 32],
}

/// Why [`check_mgmt_credential`] refused a chain, as the card reports it (slice-3 plan §4 steps 5 and 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CredentialRefusal {
    /// A SEAM-13 code: `ID_CERT_CHAIN_INVALID` (not exactly `[leaf, CA]`, an unparseable leaf, a subject key that is
    /// not `MK`, a leaf the CA did not sign, an EKU missing or without clientAuth, a leaf with basicConstraints CA:true,
    /// another signature algorithm) or `ID_CERT_EXPIRED`
    /// (the leaf is past its `notAfter`).
    Id(IdCode),
    /// The SAN is this console's and node's, but its `/binding/` segment is another generation: `CON_OWNER_CONFLICT`.
    BindingGeneration,
    /// Any other SAN difference (another console or node, no URI, two URIs): `CON_WRONG_CONSOLE`.
    ConsoleOrNode,
}

impl CredentialRefusal {
    /// The registered code the card logs and maps (SEAM-13 §6.1, SEAM-23 §6.1).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            CredentialRefusal::Id(c) => c.as_str(),
            CredentialRefusal::BindingGeneration => "CON_OWNER_CONFLICT",
            CredentialRefusal::ConsoleOrNode => "CON_WRONG_CONSOLE",
        }
    }
}

/// The card-side check of a delivered management credential (module doc), in order:
/// 1. `chain` is exactly `[leaf, CA]` and the leaf parses;
/// 2. the leaf's subject key is byte-equal to `mk_spki` (`MK`);
/// 3. the leaf carries exactly one SAN URI, equal to [`mgmt_credential_uri`]`(console_identity, node_id,
///    binding_generation)`;
/// 4. the leaf verifies under the delivered CA as the only anchor (trusted on first use, OQ-12), ECDSA P-256 SHA-256,
///    at `now_s` (the card's wall clock, OQ-14), or, when the leaf's `notBefore` is still ahead of `now_s`, at that
///    `notBefore`; the leaf must carry an EKU listing clientAuth (a missing EKU or another purpose only is refused)
///    and must not be a CA (basicConstraints CA:true is refused), both enforced by webpki's end-entity checks
///    (nv-stx7's SEAM-13 ruling of 7 November 2026);
/// 5. the leaf is not past its `notAfter`.
///
/// # Errors
/// [`CredentialRefusal`]; the first failing step wins.
pub fn check_mgmt_credential(
    chain: &[CertificateDer<'_>],
    mk_spki: &[u8],
    console_identity: &str,
    node_id: &NodeId,
    binding_generation: u64,
    now_s: u64,
) -> Result<MgmtCredentialFacts, CredentialRefusal> {
    let invalid = CredentialRefusal::Id(IdCode::CertChainInvalid);
    let [leaf, ca] = chain else {
        return Err(invalid);
    };
    let ee = webpki::EndEntityCert::try_from(leaf).map_err(|_| invalid)?;
    // SEAM-13 INV-ID-15: the credential is key-bound; its subject key is this card's MK
    if ee.subject_public_key_info().as_ref() != mk_spki {
        return Err(invalid);
    }
    let mut uris = ee.valid_uri_names();
    let (Some(uri), None) = (uris.next(), uris.next()) else {
        return Err(CredentialRefusal::ConsoleOrNode);
    };
    // SEAM-23 INV-CON-03: issued for this exact console, node and binding generation
    if uri != mgmt_credential_uri(console_identity, node_id, binding_generation) {
        return Err(if uri.starts_with(&uri_prefix(console_identity, node_id)) {
            CredentialRefusal::BindingGeneration
        } else {
            CredentialRefusal::ConsoleOrNode
        });
    }
    let anchor = webpki::anchor_from_trusted_cert(ca).map_err(|_| invalid)?;
    let anchors = [anchor];
    // SEAM-13 INV-ID-37: the end-entity role refuses a CA:true leaf (CaUsedAsEndEntity), and the required clientAuth
    // EKU refuses a missing EKU or one with other purposes only; both map to ID_CERT_CHAIN_INVALID below
    let verify_at = |secs: u64| {
        ee.verify_for_usage(
            SIG_ALGS,
            &anchors,
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(secs)),
            webpki::KeyUsage::required(EKU_CLIENT_AUTH),
            None,
            None,
        )
        .map(|_| ())
    };
    match verify_at(now_s) {
        Ok(()) => {}
        // the card's clock behind the console's: the chain must still verify at the leaf's own notBefore
        Err(webpki::Error::CertNotValidYet { not_before, .. }) => {
            verify_at(not_before.as_secs()).map_err(|_| invalid)?;
        }
        Err(webpki::Error::CertExpired { .. }) => {
            return Err(CredentialRefusal::Id(IdCode::CertExpired));
        }
        Err(_) => return Err(invalid),
    }
    // the leaf's notAfter, as webpki reads it: past every notAfter, verification reports exactly that value
    let not_after = match verify_at(u64::MAX) {
        Err(webpki::Error::CertExpired { not_after, .. }) => not_after.as_secs(),
        _ => return Err(invalid),
    };
    let mut leaf_sha256 = [0u8; 32];
    leaf_sha256.copy_from_slice(digest(&SHA256, leaf.as_ref()).as_ref());
    Ok(MgmtCredentialFacts {
        not_after,
        leaf_sha256,
    })
}

/// The validity window `(notBefore, notAfter)` of a management credential `[leaf, CA]`, Unix seconds, as webpki reads
/// the leaf (SEAM-23 RN-7: the card renews at a fraction of the current leaf's own lifetime). `None` for a chain that
/// is not exactly `[leaf, CA]`, an unparseable leaf, or a leaf that does not chain to that CA for clientAuth. This reads
/// times only: it is never an authorization decision ([`check_mgmt_credential`] is).
#[must_use]
pub fn mgmt_credential_validity(chain: &[CertificateDer<'_>]) -> Option<(u64, u64)> {
    let [leaf, ca] = chain else {
        return None;
    };
    let ee = webpki::EndEntityCert::try_from(leaf).ok()?;
    let anchors = [webpki::anchor_from_trusted_cert(ca).ok()?];
    let verify_at = |secs: u64| {
        ee.verify_for_usage(
            SIG_ALGS,
            &anchors,
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(secs)),
            webpki::KeyUsage::required(EKU_CLIENT_AUTH),
            None,
            None,
        )
        .map(|_| ())
    };
    // before every notBefore and past every notAfter, verification reports exactly that bound
    let not_before = match verify_at(0) {
        Err(webpki::Error::CertNotValidYet { not_before, .. }) => not_before.as_secs(),
        _ => return None,
    };
    let not_after = match verify_at(u64::MAX) {
        Err(webpki::Error::CertExpired { not_after, .. }) => not_after.as_secs(),
        _ => return None,
    };
    // the leaf must also verify inside its own window (a leaf its CA did not sign has no window here)
    verify_at(not_before).ok()?;
    (not_before <= not_after).then_some((not_before, not_after))
}
