//! The verifier bootstrap artefact (SEAM-13 §3.17 "Cluster bootstrap ceremony", step 8; INV-ID-40, INV-ID-41; S5.4
//! P3, WP-D4-04 task 2): the security administrator's root-signed statement that founds a cluster's verifier journal on
//! its first member.
//!
//! The first verifier member has no peer to admit it, so its admission is the security administrator's alone: the
//! cluster identity root, held offline, signs this artefact naming the first member (its card, member ID, member key
//! and journal node), the `verifier` listener leaf it serves with, and the security administrator's member-approval key
//! (P-256, [`crate::member_approval`]). The verifier journal records it once, as its ceremony record; from then on the
//! journal pins that approval key, and every member checks each later admission's approval under it when the record
//! applies. The root signature is the "independently authorized security-administrator bootstrap" of INV-ID-40.
//!
//! - **Form.** An untagged COSE_Sign1 (`nvstx-dcbor-v1`, SEAM-02 §3.16b) signed ES384 by the cluster identity root, at
//!   most [`BOOTSTRAP_CAP`] bytes, `x5chain` exactly the root certificate, an empty `external_aad` and the content type
//!   [`CONTENT_TYPE`]: [`crate::trust`]'s root-signature check, so the root counts only under the caller's pin (SHA-256
//!   of its DER SPKI), never because the artefact names it.
//! - **The payload is strict.** Keys 1-11 are all required; any other key, a wrong type or a wrong length refuses it.
//!
//! | Key | Field | Type |
//! |---|---|---|
//! | 1 | `version` | uint, 1 |
//! | 2 | `trust_domain` | text, 1-255 bytes |
//! | 3 | `cluster_id` | bstr 16 |
//! | 4 | `node_id` (the first member's card) | bstr 16 |
//! | 5 | `member_id` | bstr 16 |
//! | 6 | `member_key_spki_sha256` | bstr 32 |
//! | 7 | `raft_node` | uint, never 0 |
//! | 8 | `admin_approval_key` (a P-256 `SubjectPublicKeyInfo` DER) | bstr 91 |
//! | 9 | `issued_at_ms` | uint |
//! | 10 | `not_after_ms` | uint, after `issued_at_ms`, at most [`MAX_LIFETIME_MS`] later |
//! | 11 | `listener_leaf_spki_sha256` (the bootstrap `verifier` leaf from the offline `svc-issuing-bootstrap` CA) | bstr 32 |
//!
//! - **Bound to the cluster and a window.** `trust_domain` and `cluster_id` must be the verifier's. The window is the
//!   bootstrap admission TTL (`identity.bootstrap_admission_ttl_s`, at most 72 h, §3.25): the first member serves on
//!   the artefact only inside it, until another member issues its replacements (INV-ID-41). [`verify_verifier_bootstrap`]
//!   checks it at the caller's `now_ms` (no clock is read); [`verify_verifier_bootstrap_record`] is every other check,
//!   with no time input, for the journal's apply on every member.
//!
//! Refusals map to existing §6.1 codes ([`VerifierBootstrapError::code`]).

use aws_lc_rs::digest::{SHA256, digest};
use nv_stx_dcbor::DValue;
use nv_stx_dcbor::cose::{CoseAlg, Sign1Header, sign1};

use crate::evidence::IdCode;
use crate::member_approval::{p256_point_of_spki, p256_spki_sha256};
use crate::trust::{TrustBundleError, cert_spki_sha256, verify_root_signed};

/// The protected-header content type of a v1 verifier bootstrap artefact.
pub const CONTENT_TYPE: &str = "application/nvstx-verifier-bootstrap+cbor;v=1";
/// The COSE `external_aad`: empty; the content type separates it from every other root-signed statement.
pub const EXTERNAL_AAD: &[u8] = b"";
/// The largest encoded artefact (the root certificate rides in `x5chain`).
pub const BOOTSTRAP_CAP: usize = 4096;
/// The longest window: `identity.bootstrap_admission_ttl_s`'s upper bound, 259 200 s (SEAM-13 §3.25).
pub const MAX_LIFETIME_MS: u64 = 259_200_000;
const MAX_DOMAIN_LEN: usize = 255;

const K_VERSION: u64 = 1;
const K_TRUST_DOMAIN: u64 = 2;
const K_CLUSTER_ID: u64 = 3;
const K_NODE_ID: u64 = 4;
const K_MEMBER_ID: u64 = 5;
const K_MEMBER_KEY: u64 = 6;
const K_RAFT_NODE: u64 = 7;
const K_ADMIN_KEY: u64 = 8;
const K_ISSUED_AT_MS: u64 = 9;
const K_NOT_AFTER_MS: u64 = 10;
const K_LISTENER_LEAF: u64 = 11;
const LAST_KEY: u64 = K_LISTENER_LEAF;

/// The artefact's fields (payload keys 2-11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierBootstrap {
    /// The verifier's trust domain.
    pub trust_domain: String,
    /// The verifier's cluster.
    pub cluster_id: [u8; 16],
    /// The first member's card (`NodeId` bytes).
    pub node_id: [u8; 16],
    /// The first member's `VerifierMemberId`.
    pub member_id: [u8; 16],
    /// SHA-256 of the first member's member-key `SubjectPublicKeyInfo` DER.
    pub member_key_spki_sha256: [u8; 32],
    /// The first member's node in the journal's consensus group (never 0).
    pub raft_node: u64,
    /// The security administrator's member-approval key: its uncompressed P-256 point (key 8 carries its SPKI DER).
    pub admin_approval_key: [u8; 65],
    /// When it was signed, Unix ms.
    pub issued_at_ms: u64,
    /// The first member serves on it only before this time, Unix ms.
    pub not_after_ms: u64,
    /// SHA-256 of the SPKI DER of the bootstrap `verifier` listener leaf the first member serves with.
    pub listener_leaf_spki_sha256: [u8; 32],
}

impl VerifierBootstrap {
    /// SHA-256 of the approval key's `SubjectPublicKeyInfo` DER: the pin the journal keeps.
    pub fn admin_approval_key_spki_sha256(&self) -> [u8; 32] {
        p256_spki_sha256(&self.admin_approval_key)
    }
}

/// An artefact that verified under the pinned root. Only [`verify_verifier_bootstrap`] and
/// [`verify_verifier_bootstrap_record`] build one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedVerifierBootstrap {
    bootstrap: VerifierBootstrap,
    payload_digest: [u8; 32],
    root_pin: [u8; 32],
    cose: Vec<u8>,
}

impl VerifiedVerifierBootstrap {
    /// The verified fields.
    pub fn bootstrap(&self) -> &VerifierBootstrap {
        &self.bootstrap
    }
    /// SHA-256 of the signed payload's canonical bytes.
    pub fn payload_digest(&self) -> [u8; 32] {
        self.payload_digest
    }
    /// The root pin it verified under.
    pub fn root_pin(&self) -> [u8; 32] {
        self.root_pin
    }
    /// The COSE_Sign1 bytes that verified (the journal's ceremony record carries them).
    pub fn cose_bytes(&self) -> &[u8] {
        &self.cose
    }
}

/// Why an artefact was refused or could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifierBootstrapError {
    /// Larger than [`BOOTSTRAP_CAP`].
    TooLarge,
    /// The root-signature check refused it (COSE shape, header, pin or signature).
    Root(TrustBundleError),
    /// The payload breaks the v1 schema; the detail names the rule.
    Malformed(&'static str),
    /// `version` is not 1.
    UnsupportedVersion,
    /// A payload key v1 does not define.
    UnknownKey,
    /// `trust_domain` or `cluster_id` is not the verifier's.
    TrustDomainMismatch,
    /// `now_ms < issued_at_ms`.
    NotYetValid,
    /// `now_ms >= not_after_ms`.
    Expired,
    /// `not_after_ms <= issued_at_ms`, or the window is longer than [`MAX_LIFETIME_MS`].
    LifetimeTooLong,
}

impl VerifierBootstrapError {
    /// The §6.1 code: not under the pinned root is `ID_CERT_CHAIN_INVALID` (as a trust bundle); another domain or
    /// cluster `ID_TRUST_DOMAIN_MISMATCH`; outside its window `ID_ADMISSION_EXPIRED`; anything else is no
    /// security-administrator authorization, `ID_POLICY_UNAUTHORIZED`.
    pub fn code(&self) -> IdCode {
        match self {
            VerifierBootstrapError::Root(e) => e.id_code(),
            VerifierBootstrapError::TrustDomainMismatch => IdCode::TrustDomainMismatch,
            VerifierBootstrapError::NotYetValid
            | VerifierBootstrapError::Expired
            | VerifierBootstrapError::LifetimeTooLong => IdCode::AdmissionExpired,
            VerifierBootstrapError::TooLarge
            | VerifierBootstrapError::Malformed(_)
            | VerifierBootstrapError::UnsupportedVersion
            | VerifierBootstrapError::UnknownKey => IdCode::PolicyUnauthorized,
        }
    }
}

impl core::fmt::Display for VerifierBootstrapError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} ({self:?})", self.code())
    }
}

impl std::error::Error for VerifierBootstrapError {}

/// The DER `SubjectPublicKeyInfo` of the uncompressed P-256 point `point`.
fn p256_spki(point: &[u8; 65]) -> Vec<u8> {
    const PREFIX: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let mut v = PREFIX.to_vec();
    v.extend_from_slice(point);
    v
}

fn check_rules(b: &VerifierBootstrap) -> Result<(), VerifierBootstrapError> {
    if b.trust_domain.is_empty() || b.trust_domain.len() > MAX_DOMAIN_LEN {
        return Err(VerifierBootstrapError::Malformed(
            "trust domain empty or too long",
        ));
    }
    if b.raft_node == 0 {
        return Err(VerifierBootstrapError::Malformed("raft node 0"));
    }
    if b.admin_approval_key[0] != 0x04 {
        return Err(VerifierBootstrapError::Malformed(
            "approval key not an uncompressed point",
        ));
    }
    if b.not_after_ms <= b.issued_at_ms || b.not_after_ms - b.issued_at_ms > MAX_LIFETIME_MS {
        return Err(VerifierBootstrapError::LifetimeTooLong);
    }
    Ok(())
}

fn encode_payload(b: &VerifierBootstrap) -> DValue {
    let bytes = |v: &[u8]| DValue::Bytes(v.to_vec());
    DValue::Map(vec![
        (DValue::Uint(K_VERSION), DValue::Uint(1)),
        (
            DValue::Uint(K_TRUST_DOMAIN),
            DValue::Text(b.trust_domain.clone()),
        ),
        (DValue::Uint(K_CLUSTER_ID), bytes(&b.cluster_id)),
        (DValue::Uint(K_NODE_ID), bytes(&b.node_id)),
        (DValue::Uint(K_MEMBER_ID), bytes(&b.member_id)),
        (DValue::Uint(K_MEMBER_KEY), bytes(&b.member_key_spki_sha256)),
        (DValue::Uint(K_RAFT_NODE), DValue::Uint(b.raft_node)),
        (
            DValue::Uint(K_ADMIN_KEY),
            DValue::Bytes(p256_spki(&b.admin_approval_key)),
        ),
        (DValue::Uint(K_ISSUED_AT_MS), DValue::Uint(b.issued_at_ms)),
        (DValue::Uint(K_NOT_AFTER_MS), DValue::Uint(b.not_after_ms)),
        (
            DValue::Uint(K_LISTENER_LEAF),
            bytes(&b.listener_leaf_spki_sha256),
        ),
    ])
}

/// Signs `b` as a v1 artefact under the cluster identity root `root_cert_der`, whose key signs the Sig_structure
/// through `sign` (ECDSA P-384 SHA-384, fixed `r || s`). For the security administrator's offline tooling and tests;
/// the output is verified under the root's own pin before it is returned.
///
/// # Errors
/// [`VerifierBootstrapError`]: the fields break the schema, the signer fails, or the result does not verify or is too
/// large.
pub fn sign_verifier_bootstrap(
    b: &VerifierBootstrap,
    root_cert_der: &[u8],
    sign: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<u8>, VerifierBootstrapError> {
    check_rules(b)?;
    let header = Sign1Header {
        alg: CoseAlg::Es384,
        content_type: Some(CONTENT_TYPE.to_owned()),
        x5chain: vec![root_cert_der.to_vec()],
    };
    let out = sign1(&header, &encode_payload(b), EXTERNAL_AAD, sign)
        .map_err(|e| VerifierBootstrapError::Root(TrustBundleError::Cose(e)))?;
    let pin = cert_spki_sha256(root_cert_der)
        .ok_or(VerifierBootstrapError::Root(TrustBundleError::NotPinned))?;
    verify_verifier_bootstrap_record(&out, &pin, &b.trust_domain, b.cluster_id)?;
    Ok(out)
}

fn get(entries: &[(DValue, DValue)], key: u64) -> Result<&DValue, VerifierBootstrapError> {
    entries
        .iter()
        .find_map(|(k, v)| match k {
            DValue::Uint(n) if *n == key => Some(v),
            _ => None,
        })
        .ok_or(VerifierBootstrapError::Malformed("required key missing"))
}

fn uint(entries: &[(DValue, DValue)], key: u64) -> Result<u64, VerifierBootstrapError> {
    match get(entries, key)? {
        DValue::Uint(n) => Ok(*n),
        _ => Err(VerifierBootstrapError::Malformed("expected uint")),
    }
}

fn fixed<const N: usize>(
    entries: &[(DValue, DValue)],
    key: u64,
) -> Result<[u8; N], VerifierBootstrapError> {
    match get(entries, key)? {
        DValue::Bytes(b) => b
            .as_slice()
            .try_into()
            .map_err(|_| VerifierBootstrapError::Malformed("bstr of the wrong length")),
        _ => Err(VerifierBootstrapError::Malformed("expected bstr")),
    }
}

fn decode_payload(payload: &DValue) -> Result<VerifierBootstrap, VerifierBootstrapError> {
    let DValue::Map(entries) = payload else {
        return Err(VerifierBootstrapError::Malformed("payload not a map"));
    };
    // strict: every key is one v1 defines; nothing unknown is skipped
    for (k, _) in entries {
        match k {
            DValue::Uint(k) if (K_VERSION..=LAST_KEY).contains(k) => {}
            _ => return Err(VerifierBootstrapError::UnknownKey),
        }
    }
    if uint(entries, K_VERSION)? != 1 {
        return Err(VerifierBootstrapError::UnsupportedVersion);
    }
    let DValue::Text(trust_domain) = get(entries, K_TRUST_DOMAIN)? else {
        return Err(VerifierBootstrapError::Malformed("expected text"));
    };
    let admin_approval_key = match get(entries, K_ADMIN_KEY)? {
        DValue::Bytes(spki) => p256_point_of_spki(spki).ok_or(
            VerifierBootstrapError::Malformed("approval key not a P-256 SubjectPublicKeyInfo"),
        )?,
        _ => return Err(VerifierBootstrapError::Malformed("expected bstr")),
    };
    let b = VerifierBootstrap {
        trust_domain: trust_domain.clone(),
        cluster_id: fixed(entries, K_CLUSTER_ID)?,
        node_id: fixed(entries, K_NODE_ID)?,
        member_id: fixed(entries, K_MEMBER_ID)?,
        member_key_spki_sha256: fixed(entries, K_MEMBER_KEY)?,
        raft_node: uint(entries, K_RAFT_NODE)?,
        admin_approval_key,
        issued_at_ms: uint(entries, K_ISSUED_AT_MS)?,
        not_after_ms: uint(entries, K_NOT_AFTER_MS)?,
        listener_leaf_spki_sha256: fixed(entries, K_LISTENER_LEAF)?,
    };
    check_rules(&b)?;
    Ok(b)
}

/// Every check of [`verify_verifier_bootstrap`] except the window: size; the root signature under `root_pin` (COSE
/// shape, ES384, [`CONTENT_TYPE`], `x5chain` the pinned root); the payload schema (the lifetime bound included); trust
/// domain and cluster. No time input, so the same bytes give the same answer on every caller: the verifier journal
/// runs it when the ceremony record applies, on every member.
///
/// # Errors
/// [`VerifierBootstrapError`], never `NotYetValid` or `Expired`.
pub fn verify_verifier_bootstrap_record(
    bytes: &[u8],
    root_pin: &[u8; 32],
    trust_domain: &str,
    cluster_id: [u8; 16],
) -> Result<VerifiedVerifierBootstrap, VerifierBootstrapError> {
    if bytes.len() > BOOTSTRAP_CAP {
        return Err(VerifierBootstrapError::TooLarge);
    }
    // SEAM-13 INV-ID-40: the first member's admission is the security administrator's root signature, under the pin
    // the caller holds, never a key the artefact introduces
    let payload =
        verify_root_signed(bytes, root_pin, CONTENT_TYPE).map_err(VerifierBootstrapError::Root)?;
    let bootstrap = decode_payload(&payload)?;
    if bootstrap.trust_domain != trust_domain || bootstrap.cluster_id != cluster_id {
        return Err(VerifierBootstrapError::TrustDomainMismatch);
    }
    // verify1 decoded the payload under nvstx-dcbor-v1 (deterministic form only), so re-encoding gives the signed bytes
    let canonical = nv_stx_dcbor::encode(&payload)
        .map_err(|_| VerifierBootstrapError::Malformed("payload not encodable"))?;
    let mut d = [0u8; 32];
    d.copy_from_slice(digest(&SHA256, &canonical).as_ref());
    Ok(VerifiedVerifierBootstrap {
        bootstrap,
        payload_digest: d,
        root_pin: *root_pin,
        cose: bytes.to_vec(),
    })
}

/// Verifies `bytes` as a v1 artefact under the root pin `root_pin`, for `trust_domain` and `cluster_id`, at the
/// caller's time `now_ms`: [`verify_verifier_bootstrap_record`], then the window.
///
/// # Errors
/// [`VerifierBootstrapError`]; [`VerifierBootstrapError::code`] gives the §6.1 code.
pub fn verify_verifier_bootstrap(
    bytes: &[u8],
    root_pin: &[u8; 32],
    trust_domain: &str,
    cluster_id: [u8; 16],
    now_ms: u64,
) -> Result<VerifiedVerifierBootstrap, VerifierBootstrapError> {
    let v = verify_verifier_bootstrap_record(bytes, root_pin, trust_domain, cluster_id)?;
    if now_ms < v.bootstrap.issued_at_ms {
        return Err(VerifierBootstrapError::NotYetValid);
    }
    if now_ms >= v.bootstrap.not_after_ms {
        return Err(VerifierBootstrapError::Expired);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )] // test module; SEAM-01 §3.11

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        KeyPair as _,
    };
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};

    use super::*;

    const TD: &str = "prod";
    const CL: [u8; 16] = [0xC1; 16];
    const NOW: u64 = 1_000_000_000;

    /// A test-only cluster identity root (P-384), generated here; its private key never leaves the test.
    struct Root {
        der: Vec<u8>,
        key: EcdsaKeyPair,
    }

    impl Root {
        fn new() -> Root {
            let kp = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
            let mut p = CertificateParams::default();
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            let der = p.self_signed(&kp).unwrap().der().to_vec();
            let key =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &kp.serialize_der())
                    .unwrap();
            Root { der, key }
        }
        fn pin(&self) -> [u8; 32] {
            cert_spki_sha256(&self.der).unwrap()
        }
        fn sign(&self, b: &VerifierBootstrap) -> Vec<u8> {
            let rng = SystemRandom::new();
            sign_verifier_bootstrap(b, &self.der, |tbs| {
                self.key.sign(&rng, tbs).ok().map(|s| s.as_ref().to_vec())
            })
            .unwrap()
        }
    }

    fn artefact() -> VerifierBootstrap {
        let admin = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        VerifierBootstrap {
            trust_domain: TD.to_owned(),
            cluster_id: CL,
            node_id: [0x11; 16],
            member_id: [0x01; 16],
            member_key_spki_sha256: [0xA1; 32],
            raft_node: 1,
            admin_approval_key: admin.public_key().as_ref().try_into().unwrap(),
            issued_at_ms: NOW - 1_000,
            not_after_ms: NOW + 3_600_000,
            listener_leaf_spki_sha256: [0xB1; 32],
        }
    }

    /// S5.4 P3. ALLOW: a root-signed artefact verifies under the root's pin inside its window, with its fields, the
    /// approval key's SPKI digest and the exact COSE bytes; the record check accepts it at any time. DENY: another
    /// root's pin (`ID_CERT_CHAIN_INVALID`), a tampered payload, another domain or cluster
    /// (`ID_TRUST_DOMAIN_MISMATCH`), outside the window (`ID_ADMISSION_EXPIRED`), a window over 72 h (cannot even be
    /// signed), and another statement's content type under the same root.
    #[test]
    fn s54_p3_bootstrap_artefact_verifies_under_the_pinned_root_only() {
        let root = Root::new();
        let a = artefact();
        let bytes = root.sign(&a);
        let v = verify_verifier_bootstrap(&bytes, &root.pin(), TD, CL, NOW).unwrap();
        assert_eq!(v.bootstrap(), &a);
        assert_eq!(v.cose_bytes(), bytes.as_slice());
        assert_eq!(v.root_pin(), root.pin());
        assert_eq!(
            a.admin_approval_key_spki_sha256(),
            crate::trust::spki_sha256(&p256_spki(&a.admin_approval_key))
        );
        // the record check has no time input: the same answer as the windowed check inside the window
        assert_eq!(
            verify_verifier_bootstrap_record(&bytes, &root.pin(), TD, CL).unwrap(),
            v
        );
        // DENY: another root's pin
        let other = Root::new();
        let e = verify_verifier_bootstrap(&bytes, &other.pin(), TD, CL, NOW).unwrap_err();
        assert_eq!(e.code(), IdCode::CertChainInvalid, "{e:?}");
        // DENY: signed by another root that names itself in x5chain, under this root's pin
        let e = verify_verifier_bootstrap(&other.sign(&a), &root.pin(), TD, CL, NOW).unwrap_err();
        assert_eq!(e.code(), IdCode::CertChainInvalid, "{e:?}");
        // DENY: a tampered payload byte (the raft node, key 7 = 1)
        let mut t = bytes.clone();
        let at = t.windows(2).position(|w| w == [0x07, 0x01]).unwrap();
        t[at + 1] = 0x02;
        let e = verify_verifier_bootstrap(&t, &root.pin(), TD, CL, NOW).unwrap_err();
        assert_eq!(e.code(), IdCode::CertChainInvalid, "{e:?}");
        // DENY: another domain or cluster
        for (td, cl) in [("dev-0123456789abcdef", CL), (TD, [0xC2; 16])] {
            let e = verify_verifier_bootstrap_record(&bytes, &root.pin(), td, cl).unwrap_err();
            assert_eq!(e, VerifierBootstrapError::TrustDomainMismatch);
        }
        // DENY: outside the window
        for now in [a.issued_at_ms - 1, a.not_after_ms] {
            let e = verify_verifier_bootstrap(&bytes, &root.pin(), TD, CL, now).unwrap_err();
            assert_eq!(e.code(), IdCode::AdmissionExpired, "{now}");
        }
        // DENY: a window over the bootstrap TTL bound cannot be signed
        let long = VerifierBootstrap {
            not_after_ms: a.issued_at_ms + MAX_LIFETIME_MS + 1,
            ..a.clone()
        };
        assert_eq!(
            sign_verifier_bootstrap(&long, &root.der, |_| None),
            Err(VerifierBootstrapError::LifetimeTooLong)
        );
        // DENY: a trust-bundle-typed statement under the same root is no bootstrap artefact
        let rng = SystemRandom::new();
        let h = Sign1Header {
            alg: CoseAlg::Es384,
            content_type: Some(crate::trust::CONTENT_TYPE.to_owned()),
            x5chain: vec![root.der.clone()],
        };
        let foreign = sign1(&h, &encode_payload(&a), EXTERNAL_AAD, |tbs| {
            root.key.sign(&rng, tbs).ok().map(|s| s.as_ref().to_vec())
        })
        .unwrap();
        let e = verify_verifier_bootstrap(&foreign, &root.pin(), TD, CL, NOW).unwrap_err();
        assert_eq!(
            e,
            VerifierBootstrapError::Root(TrustBundleError::WrongHeader)
        );
    }

    /// The payload is strict: an unknown key and a missing key are refused, even under a valid root signature.
    #[test]
    fn s54_p3_bootstrap_payload_is_strict() {
        let root = Root::new();
        let rng = SystemRandom::new();
        let h = Sign1Header {
            alg: CoseAlg::Es384,
            content_type: Some(CONTENT_TYPE.to_owned()),
            x5chain: vec![root.der.clone()],
        };
        let sign = |p: &DValue| {
            sign1(&h, p, EXTERNAL_AAD, |tbs| {
                root.key.sign(&rng, tbs).ok().map(|s| s.as_ref().to_vec())
            })
            .unwrap()
        };
        let DValue::Map(mut m) = encode_payload(&artefact()) else {
            panic!("a map")
        };
        let mut extra = m.clone();
        extra.push((DValue::Uint(12), DValue::Uint(0)));
        assert_eq!(
            verify_verifier_bootstrap_record(&sign(&DValue::Map(extra)), &root.pin(), TD, CL),
            Err(VerifierBootstrapError::UnknownKey)
        );
        m.pop();
        assert_eq!(
            verify_verifier_bootstrap_record(&sign(&DValue::Map(m)), &root.pin(), TD, CL),
            Err(VerifierBootstrapError::Malformed("required key missing"))
        );
    }
}
