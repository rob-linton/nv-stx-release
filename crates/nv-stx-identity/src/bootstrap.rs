//! The first-tenant bootstrap statement (P9 9a; SEAM-13 §3.4 trust bundle, SEAM-14 bootstrap). Schema:
//! `schemas/records/id/tenant-bootstrap.v1.cddl`; v2 adds key 11 (R-CRED, nv-stx7's SEAM-13 ruling of 10 November
//! 2026, A1).
//!
//! The statement asks storage to write a cluster's one first tenant: its namespace, root principal and first bucket.
//! It is an untagged COSE_Sign1 (`nvstx-dcbor-v1`, SEAM-02 §3.16b), ES256, at most [`BOOTSTRAP_CAP`] bytes, with no
//! `kid` and an empty `external_aad`; the content type [`CONTENT_TYPE`] separates it from every other COSE_Sign1 an
//! nv-stx key signs (a decision's bytes are never a statement).
//!
//! - **Who signs.** A trust-bundle member holding [`Capability::TenantBootstrap`], never the cluster root. The verifier
//!   tries every usable key of that capability (retired members excluded by
//!   [`VerifiedTrustBundle::member_keys`]); exactly one must verify (OD-ID-30 (a), as decisions). No match and an
//!   ambiguous match both refuse.
//! - **The payload is strict.** Keys 1-10 are all required; any other key, a wrong type, an empty or over-long name
//!   refuses the whole statement. **v2** (version 2, content type [`CONTENT_TYPE_V2`]) also requires key 11,
//!   `owner_recipient`: the P-256 SubjectPublicKeyInfo (91 bytes, a valid uncompressed point, never a tenant-bootstrap
//!   member's own key) to which storage HPKE-seals the first owner's S3 secret ([`crate::first_owner`]). A v1 statement
//!   still verifies and mints no owner credential; a v1 content type never carries a v2 payload, nor the reverse. It carries names only: storage mints the tenant, namespace and principal IDs and
//!   checks the names against the SEAM-02 rules before writing anything.
//! - **Bound to the cluster and to a short window.** `trust_domain` and `cluster_id` must equal the bundle's, and the
//!   statement holds only while `issued_at_ms <= now_ms < not_after_ms`, with `not_after_ms - issued_at_ms` at most
//!   [`MAX_LIFETIME_MS`]. No clock is read: `now_ms` is the caller's trusted time (SEAM-06; P8).
//! - **The protected header is strict.** It holds the algorithm and the content type only: an `x5chain` (or any other
//!   label `nv-stx-dcbor` admits) refuses the statement, as the schema says.
//! - **Single use is storage's.** [`VerifiedBootstrap::payload_digest`] (SHA-256 of the signed `nvstx-dcbor-v1`
//!   payload, never of the COSE object) is what storage's bootstrap latch records. A re-signed or malleated copy of
//!   the same payload has the same digest and resumes; a change to any field (the 16-byte nonce included) is another
//!   statement and is refused there (nv-stx5's SEAM-03 ruling).
//!
//! Only [`verify_bootstrap`] builds a [`VerifiedBootstrap`]. Refusals map to existing §6.1 codes
//! ([`BootstrapError::code`]); there is no new error family.

use aws_lc_rs::agreement::{ECDH_P256, ParsedPublicKey, UnparsedPublicKey as AgreementKey};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use nv_stx_dcbor::DValue;
use nv_stx_dcbor::cose::{CoseAlg, Sign1Error, Sign1Header, sign1, verify1};

use crate::cert::{P256_SPKI_LEN, P256_SPKI_PREFIX};
use crate::decision::codec::MAX_MEMBER_KEYS;
use crate::evidence::IdCode;
use crate::trust::{Capability, VerifiedTrustBundle};

/// The protected-header content type of a v1 bootstrap statement.
pub const CONTENT_TYPE: &str = "application/nvstx-tenant-bootstrap+cbor;v=1";
/// The protected-header content type of a v2 bootstrap statement (key 11 `owner_recipient`).
pub const CONTENT_TYPE_V2: &str = "application/nvstx-tenant-bootstrap+cbor;v=2";
/// The COSE `external_aad`: empty; the content type separates statements from decisions, bundles and feeds.
pub const EXTERNAL_AAD: &[u8] = b"";
/// The largest encoded statement.
pub const BOOTSTRAP_CAP: usize = 4096;
/// The longest a statement may be valid for: one hour from `issued_at_ms`.
pub const MAX_LIFETIME_MS: u64 = 3_600_000;
/// The longest name (tenant, namespace, principal or bucket), in bytes. The SEAM-02 name rules are storage's to apply.
pub const MAX_NAME_LEN: usize = 255;

const K_VERSION: u64 = 1;
const K_TRUST_DOMAIN: u64 = 2;
const K_CLUSTER_ID: u64 = 3;
const K_TENANT_NAME: u64 = 4;
const K_NAMESPACE_NAME: u64 = 5;
const K_PRINCIPAL_NAME: u64 = 6;
const K_BUCKET_NAME: u64 = 7;
const K_NONCE: u64 = 8;
const K_ISSUED_AT_MS: u64 = 9;
const K_NOT_AFTER_MS: u64 = 10;
const K_OWNER_RECIPIENT: u64 = 11;
const KEYS: [u64; 11] = [
    K_VERSION,
    K_TRUST_DOMAIN,
    K_CLUSTER_ID,
    K_TENANT_NAME,
    K_NAMESPACE_NAME,
    K_PRINCIPAL_NAME,
    K_BUCKET_NAME,
    K_NONCE,
    K_ISSUED_AT_MS,
    K_NOT_AFTER_MS,
    K_OWNER_RECIPIENT,
];

/// The statement's fields (payload keys 2-11; key 1 is the version: 2 with `owner_recipient`, 1 without).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantBootstrap {
    /// The bundle's trust domain (`prod` or `dev-<id>`).
    pub trust_domain: String,
    /// The bundle's cluster.
    pub cluster_id: [u8; 16],
    /// The first tenant's name.
    pub tenant_name: String,
    /// Its first namespace's name.
    pub namespace_name: String,
    /// Its root principal's name.
    pub principal_name: String,
    /// Its first bucket's name.
    pub bucket_name: String,
    /// Fresh random bytes from the signer, so two statements with equal fields differ.
    pub nonce: [u8; 16],
    /// When it was signed, Unix ms.
    pub issued_at_ms: u64,
    /// It is refused at or after this time, Unix ms.
    pub not_after_ms: u64,
    /// (v2, key 11) The first owner's delivery key: a P-256 SubjectPublicKeyInfo DER ([`P256_SPKI_LEN`] bytes). `None`
    /// is a v1 statement, which mints no owner credential.
    pub owner_recipient: Option<Vec<u8>>,
}

impl TenantBootstrap {
    /// The payload version: 2 with an `owner_recipient`, 1 without.
    pub fn version(&self) -> u64 {
        if self.owner_recipient.is_some() { 2 } else { 1 }
    }

    fn content_type(&self) -> &'static str {
        if self.owner_recipient.is_some() {
            CONTENT_TYPE_V2
        } else {
            CONTENT_TYPE
        }
    }
}

/// A statement that verified under a trust bundle at the caller's time. Only [`verify_bootstrap`] builds one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBootstrap {
    statement: TenantBootstrap,
    signer: [u8; 16],
    payload_digest: [u8; 32],
}

impl VerifiedBootstrap {
    /// The verified fields.
    pub fn statement(&self) -> &TenantBootstrap {
        &self.statement
    }
    /// The `VerifierMemberId` whose key verified.
    pub fn signer(&self) -> [u8; 16] {
        self.signer
    }
    /// SHA-256 of the signed payload's canonical `nvstx-dcbor-v1` bytes (not of the COSE object, so the signature is
    /// not part of it): the value storage's bootstrap latch records.
    pub fn payload_digest(&self) -> [u8; 32] {
        self.payload_digest
    }
}

/// Why a statement was refused or could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootstrapError {
    /// Larger than [`BOOTSTRAP_CAP`].
    TooLarge,
    /// Not a `nvstx-dcbor-v1` COSE_Sign1, or a payload that breaks the schema; the detail names the rule.
    Malformed(&'static str),
    /// The protected content type is not [`CONTENT_TYPE`] (a decision, bundle or feed presented as a statement).
    WrongContentType,
    /// The algorithm is not ES256.
    UnsupportedAlg,
    /// The protected header carries a label beyond the algorithm and the content type (an `x5chain`).
    HeaderNotAllowed,
    /// The bundle offers more than [`MAX_MEMBER_KEYS`] tenant-bootstrap keys.
    TooManyMemberKeys,
    /// No usable tenant-bootstrap member key verifies the signature.
    UnknownSigner,
    /// Two or more usable member keys verify it.
    AmbiguousSigner,
    /// `version` is not 1 or 2, or differs from the content type's.
    UnsupportedVersion,
    /// A payload key the version does not define (key 11 in a v1 payload).
    UnknownKey,
    /// (v2) `owner_recipient` is not a P-256 SubjectPublicKeyInfo with a valid point, or is a tenant-bootstrap
    /// member's own key.
    BadOwnerRecipient,
    /// `trust_domain` or `cluster_id` differs from the bundle's.
    TrustDomainMismatch,
    /// `now_ms < issued_at_ms`.
    NotYetValid,
    /// `now_ms >= not_after_ms`.
    Expired,
    /// `not_after_ms <= issued_at_ms`, or the window is longer than [`MAX_LIFETIME_MS`].
    LifetimeTooLong,
    /// The signer failed or returned a signature of the wrong length.
    SignerFailed,
}

impl BootstrapError {
    /// The §6.1 code. A statement that does not verify under the bundle does not reach the trust root
    /// (`ID_CERT_CHAIN_INVALID`, as a bundle refusal); another domain or cluster is `ID_TRUST_DOMAIN_MISMATCH`; a
    /// statement outside its window is `ID_ADMISSION_EXPIRED`.
    pub fn code(self) -> IdCode {
        match self {
            BootstrapError::TrustDomainMismatch => IdCode::TrustDomainMismatch,
            BootstrapError::NotYetValid
            | BootstrapError::Expired
            | BootstrapError::LifetimeTooLong => IdCode::AdmissionExpired,
            BootstrapError::TooLarge
            | BootstrapError::Malformed(_)
            | BootstrapError::WrongContentType
            | BootstrapError::UnsupportedAlg
            | BootstrapError::HeaderNotAllowed
            | BootstrapError::TooManyMemberKeys
            | BootstrapError::UnknownSigner
            | BootstrapError::AmbiguousSigner
            | BootstrapError::UnsupportedVersion
            | BootstrapError::UnknownKey
            | BootstrapError::BadOwnerRecipient
            | BootstrapError::SignerFailed => IdCode::CertChainInvalid,
        }
    }
}

impl core::fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} ({self:?})", self.code())
    }
}

impl std::error::Error for BootstrapError {}

fn check_name(n: &str) -> Result<(), BootstrapError> {
    if n.is_empty() || n.len() > MAX_NAME_LEN {
        return Err(BootstrapError::Malformed("name empty or too long"));
    }
    Ok(())
}

fn check_rules(s: &TenantBootstrap) -> Result<(), BootstrapError> {
    for n in [
        &s.trust_domain,
        &s.tenant_name,
        &s.namespace_name,
        &s.principal_name,
        &s.bucket_name,
    ] {
        check_name(n)?;
    }
    if s.not_after_ms <= s.issued_at_ms || s.not_after_ms - s.issued_at_ms > MAX_LIFETIME_MS {
        return Err(BootstrapError::LifetimeTooLong);
    }
    if let Some(spki) = &s.owner_recipient {
        recipient_point(spki)?;
    }
    Ok(())
}

/// (v2) The uncompressed point of an `owner_recipient`: exactly the [`P256_SPKI_PREFIX`] form, and a point aws-lc
/// accepts as a P-256 public key (on the curve; the identity has no uncompressed encoding) (nv-stx7, A1).
pub(crate) fn recipient_point(spki: &[u8]) -> Result<&[u8], BootstrapError> {
    // SEAM-13 INV-ID-14: the delivery key is checked before anything is sealed to it
    if spki.len() != P256_SPKI_LEN || !spki.starts_with(&P256_SPKI_PREFIX) {
        return Err(BootstrapError::BadOwnerRecipient);
    }
    let point = &spki[P256_SPKI_PREFIX.len()..];
    if point.first() != Some(&0x04)
        || ParsedPublicKey::try_from(&AgreementKey::new(&ECDH_P256, point)).is_err()
    {
        return Err(BootstrapError::BadOwnerRecipient);
    }
    Ok(point)
}

fn encode_payload(s: &TenantBootstrap) -> DValue {
    let text = |t: &str| DValue::Text(t.to_owned());
    let mut entries = vec![
        (DValue::Uint(K_VERSION), DValue::Uint(s.version())),
        (DValue::Uint(K_TRUST_DOMAIN), text(&s.trust_domain)),
        (
            DValue::Uint(K_CLUSTER_ID),
            DValue::Bytes(s.cluster_id.to_vec()),
        ),
        (DValue::Uint(K_TENANT_NAME), text(&s.tenant_name)),
        (DValue::Uint(K_NAMESPACE_NAME), text(&s.namespace_name)),
        (DValue::Uint(K_PRINCIPAL_NAME), text(&s.principal_name)),
        (DValue::Uint(K_BUCKET_NAME), text(&s.bucket_name)),
        (DValue::Uint(K_NONCE), DValue::Bytes(s.nonce.to_vec())),
        (DValue::Uint(K_ISSUED_AT_MS), DValue::Uint(s.issued_at_ms)),
        (DValue::Uint(K_NOT_AFTER_MS), DValue::Uint(s.not_after_ms)),
    ];
    if let Some(r) = &s.owner_recipient {
        entries.push((DValue::Uint(K_OWNER_RECIPIENT), DValue::Bytes(r.clone())));
    }
    DValue::Map(entries)
}

/// Signs `s` as a v1 statement, or a v2 one when it carries an `owner_recipient`; `sign` is the tenant-bootstrap member's key over the Sig_structure (ECDSA P-256
/// SHA-256, fixed `r || s`). For the offline key holder and its tooling.
///
/// # Errors
/// [`BootstrapError`]: the fields break the schema (names, window), the signer fails, or the result is too large.
pub fn sign_bootstrap(
    s: &TenantBootstrap,
    sign: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<u8>, BootstrapError> {
    check_rules(s)?;
    let mut header = Sign1Header::new(CoseAlg::Es256);
    header.content_type = Some(s.content_type().to_owned());
    let out = sign1(&header, &encode_payload(s), EXTERNAL_AAD, sign).map_err(|e| match e {
        Sign1Error::SignerFailed | Sign1Error::SignatureLength => BootstrapError::SignerFailed,
        _ => BootstrapError::Malformed("payload not encodable"),
    })?;
    if out.len() > BOOTSTRAP_CAP {
        return Err(BootstrapError::TooLarge);
    }
    Ok(out)
}

fn get(entries: &[(DValue, DValue)], key: u64) -> Result<&DValue, BootstrapError> {
    entries
        .iter()
        .find_map(|(k, v)| match k {
            DValue::Uint(n) if *n == key => Some(v),
            _ => None,
        })
        .ok_or(BootstrapError::Malformed("required key missing"))
}

fn uint(entries: &[(DValue, DValue)], key: u64) -> Result<u64, BootstrapError> {
    match get(entries, key)? {
        DValue::Uint(n) => Ok(*n),
        _ => Err(BootstrapError::Malformed("expected uint")),
    }
}

fn text(entries: &[(DValue, DValue)], key: u64) -> Result<String, BootstrapError> {
    match get(entries, key)? {
        DValue::Text(t) => Ok(t.clone()),
        _ => Err(BootstrapError::Malformed("expected text")),
    }
}

fn b16(entries: &[(DValue, DValue)], key: u64) -> Result<[u8; 16], BootstrapError> {
    match get(entries, key)? {
        DValue::Bytes(b) => b
            .as_slice()
            .try_into()
            .map_err(|_| BootstrapError::Malformed("expected bstr 16")),
        _ => Err(BootstrapError::Malformed("expected bstr 16")),
    }
}

/// Decodes the payload of a statement whose protected content type says `version`.
fn decode_payload(payload: &DValue, version: u64) -> Result<TenantBootstrap, BootstrapError> {
    let DValue::Map(entries) = payload else {
        return Err(BootstrapError::Malformed("payload not a map"));
    };
    // Strict: every key is one the version defines; nothing unknown is skipped.
    for (k, _) in entries {
        match k {
            DValue::Uint(k) if KEYS.contains(k) && (version == 2 || *k != K_OWNER_RECIPIENT) => {}
            _ => return Err(BootstrapError::UnknownKey),
        }
    }
    // SEAM-13 INV-ID-14: the payload's version is the content type's, never a v2 payload under ;v=1 or the reverse
    if uint(entries, K_VERSION)? != version {
        return Err(BootstrapError::UnsupportedVersion);
    }
    let owner_recipient = match version {
        2 => match get(entries, K_OWNER_RECIPIENT)? {
            DValue::Bytes(b) => Some(b.clone()),
            _ => return Err(BootstrapError::BadOwnerRecipient),
        },
        _ => None,
    };
    let s = TenantBootstrap {
        trust_domain: text(entries, K_TRUST_DOMAIN)?,
        cluster_id: b16(entries, K_CLUSTER_ID)?,
        tenant_name: text(entries, K_TENANT_NAME)?,
        namespace_name: text(entries, K_NAMESPACE_NAME)?,
        principal_name: text(entries, K_PRINCIPAL_NAME)?,
        bucket_name: text(entries, K_BUCKET_NAME)?,
        nonce: b16(entries, K_NONCE)?,
        issued_at_ms: uint(entries, K_ISSUED_AT_MS)?,
        not_after_ms: uint(entries, K_NOT_AFTER_MS)?,
        owner_recipient,
    };
    check_rules(&s)?;
    Ok(s)
}

#[derive(Default)]
struct Trial {
    /// The payload version the content type names (1 or 2); 0 for any other content type.
    version: u64,
    content_type_ok: bool,
    alg_ok: bool,
    header_ok: bool,
    matched: Vec<usize>,
}

/// Verifies `bytes` as a v1 or v2 statement under `bundle` at the caller's trusted time `now_ms`. In order, first failure
/// wins: size; the COSE object, content type and algorithm; the signature with exactly one usable
/// [`Capability::TenantBootstrap`] member key; the payload schema; trust domain and cluster; the validity window.
///
/// # Errors
/// [`BootstrapError`]; [`BootstrapError::code`] gives the §6.1 code.
pub fn verify_bootstrap(
    bytes: &[u8],
    bundle: &VerifiedTrustBundle,
    now_ms: u64,
) -> Result<VerifiedBootstrap, BootstrapError> {
    let v = verify_signed(bytes, bundle)?;
    if now_ms < v.statement.issued_at_ms {
        return Err(BootstrapError::NotYetValid);
    }
    if now_ms >= v.statement.not_after_ms {
        return Err(BootstrapError::Expired);
    }
    Ok(v)
}

/// (P9 9b-2; XO ruling of 10 November 2026) The payload digest of a statement that passes every check of
/// [`verify_bootstrap`] except the validity window, for one use only: an expired statement is a no-op at a storage
/// start when the ClusterBootstrap latch already records this digest, and refused otherwise. It is not a
/// [`VerifiedBootstrap`], so nothing can act on an expired statement's fields.
///
/// # Errors
/// [`BootstrapError`], never `NotYetValid` or `Expired`.
pub fn verify_bootstrap_digest(
    bytes: &[u8],
    bundle: &VerifiedTrustBundle,
) -> Result<[u8; 32], BootstrapError> {
    Ok(verify_signed(bytes, bundle)?.payload_digest)
}

/// Every check of [`verify_bootstrap`] but the window.
fn verify_signed(
    bytes: &[u8],
    bundle: &VerifiedTrustBundle,
) -> Result<VerifiedBootstrap, BootstrapError> {
    if bytes.len() > BOOTSTRAP_CAP {
        return Err(BootstrapError::TooLarge);
    }
    let keys = bundle.member_keys(Capability::TenantBootstrap);
    if keys.len() > MAX_MEMBER_KEYS {
        return Err(BootstrapError::TooManyMemberKeys);
    }
    let mut trial = Trial::default();
    let verified = verify1(
        bytes,
        BOOTSTRAP_CAP,
        EXTERNAL_AAD,
        |header, tbs, signature| {
            trial.version = match header.content_type.as_deref() {
                Some(CONTENT_TYPE) => 1,
                Some(CONTENT_TYPE_V2) => 2,
                _ => 0,
            };
            trial.content_type_ok = trial.version != 0;
            trial.alg_ok = header.alg == CoseAlg::Es256;
            // Only alg and content type: nv-stx-dcbor admits x5chain as well, the statement never carries one.
            trial.header_ok = header.x5chain.is_empty();
            if !trial.content_type_ok || !trial.alg_ok || !trial.header_ok {
                return false;
            }
            // OD-ID-30 (a), as decisions: every usable key is tried with no early exit; exactly one must verify.
            for (i, k) in keys.iter().enumerate() {
                if UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, k.public_key)
                    .verify(tbs, signature)
                    .is_ok()
                {
                    trial.matched.push(i);
                }
            }
            trial.matched.len() == 1
        },
    );
    let verified = match verified {
        Ok(v) => v,
        Err(Sign1Error::BadSignature) => {
            return Err(if !trial.content_type_ok {
                BootstrapError::WrongContentType
            } else if !trial.alg_ok {
                BootstrapError::UnsupportedAlg
            } else if !trial.header_ok {
                BootstrapError::HeaderNotAllowed
            } else if trial.matched.is_empty() {
                BootstrapError::UnknownSigner
            } else {
                BootstrapError::AmbiguousSigner
            });
        }
        Err(Sign1Error::UnknownAlg) => return Err(BootstrapError::UnsupportedAlg),
        Err(_) => return Err(BootstrapError::Malformed("not a v1 COSE_Sign1")),
    };
    let [signer_index] = trial.matched.as_slice() else {
        return Err(BootstrapError::AmbiguousSigner);
    };
    let signer = keys
        .get(*signer_index)
        .ok_or(BootstrapError::UnknownSigner)?
        .member_id;
    let statement = decode_payload(&verified.payload, trial.version)?;
    if let Some(spki) = &statement.owner_recipient {
        let point = recipient_point(spki)?;
        // SEAM-13 INV-ID-14: the delivery key is never a tenant-bootstrap member's own signing key (nv-stx7, A1)
        if keys.iter().any(|k| k.public_key == point) {
            return Err(BootstrapError::BadOwnerRecipient);
        }
    }
    if statement.trust_domain != bundle.trust_domain()
        || statement.cluster_id != bundle.cluster_id()
    {
        return Err(BootstrapError::TrustDomainMismatch);
    }
    // verify1 decoded the payload under nvstx-dcbor-v1, which admits only the deterministic form, so re-encoding it
    // gives exactly the signed payload bytes.
    let payload = nv_stx_dcbor::encode(&verified.payload)
        .map_err(|_| BootstrapError::Malformed("payload not encodable"))?;
    let mut d = [0u8; 32];
    d.copy_from_slice(digest(&SHA256, &payload).as_ref());
    Ok(VerifiedBootstrap {
        statement,
        signer,
        payload_digest: d,
    })
}
