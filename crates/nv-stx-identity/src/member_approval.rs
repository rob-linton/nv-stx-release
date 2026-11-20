//! The security-administrator approval of a new verifier member (SEAM-13 INV-ID-40, §3.17 "Cluster bootstrap
//! ceremony": "V2 is admitted by V1 plus security-administrator approval"; S5.4 P1, WP-D4-04 task 0).
//!
//! INV-ID-40 admits a verifier member only through an already trusted peer (the sponsor, a current voter of the
//! replicated verifier journal) **plus** an independently authorized security-administrator approval. This module is
//! the approval half: a signed statement naming the candidate, its member key and its sponsor, verified under the
//! administrator's pinned public key. The peer half (the sponsor is a voter, two new members never admit each other)
//! is the verifier journal's, which re-checks it on every member when the admission record applies.
//!
//! - **Form.** An untagged COSE_Sign1 (`nvstx-dcbor-v1`, SEAM-02 §3.16b), ES256, at most [`APPROVAL_CAP`] bytes, no
//!   `kid`, no `x5chain`, an empty `external_aad`, and the content type [`CONTENT_TYPE`], which separates it from every
//!   other COSE_Sign1 (a decision, a bundle, a feed or a tenant-bootstrap statement is never an approval). The form is
//!   [`crate::bootstrap`]'s.
//! - **Who signs.** The security administrator's ES256 key, offline. The verifier holds only its public key, pinned
//!   by the operator (`nv-stx-verifier serve --admin-approval-key`, a `PUBLIC KEY` PEM): the approval is independent of
//!   every verifier member key, so no member, and no two new members together, can make one.
//! - **The payload is strict.** Keys 1-7, 9 and 10 are required, key 8 (`replaces`) is optional; any other key, a
//!   wrong type or a wrong length refuses the whole approval.
//! - **Bound to the cluster and a window.** `trust_domain` and `cluster_id` must be the verifier's, and the approval
//!   holds only while `issued_at_ms <= now_ms < not_after_ms`, with the window at most [`MAX_LIFETIME_MS`]. No clock is
//!   read: `now_ms` is the caller's.
//! - **Once.** [`VerifiedMemberApproval::payload_digest`] (SHA-256 of the signed payload) is what the journal's
//!   admission record keeps, so one approval is applied once.
//!
//! - **At apply (S5.4 P3).** [`verify_member_approval_record`] is every check but the window, with no time input: the
//!   verifier journal's v2 admission record carries the COSE bytes ([`VerifiedMemberApproval::cose_bytes`]), and every
//!   member re-verifies them with it under the administrator key the journal pinned at the bootstrap ceremony
//!   ([`crate::verifier_bootstrap`]), so the same record gives the same answer on every member.
//!
//! Only [`verify_member_approval`] and [`verify_member_approval_record`] build a [`VerifiedMemberApproval`]. Refusals
//! map to existing §6.1 codes
//! ([`MemberApprovalError::code`]).

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use nv_stx_dcbor::DValue;
use nv_stx_dcbor::cose::{CoseAlg, Sign1Error, Sign1Header, sign1, verify1};

use crate::evidence::IdCode;

/// The protected-header content type of a v1 member approval.
pub const CONTENT_TYPE: &str = "application/nvstx-verifier-member-approval+cbor;v=1";
/// The COSE `external_aad`: empty; the content type separates approvals from every other statement.
pub const EXTERNAL_AAD: &[u8] = b"";
/// The largest encoded approval.
pub const APPROVAL_CAP: usize = 2048;
/// The longest an approval may be valid for: one day from `issued_at_ms`.
pub const MAX_LIFETIME_MS: u64 = 86_400_000;
/// The longest trust domain, in bytes.
const MAX_DOMAIN_LEN: usize = 255;

/// The DER prefix of a P-256 `SubjectPublicKeyInfo` (id-ecPublicKey, prime256v1) holding a 65-byte uncompressed point.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

const K_VERSION: u64 = 1;
const K_TRUST_DOMAIN: u64 = 2;
const K_CLUSTER_ID: u64 = 3;
const K_MEMBER_ID: u64 = 4;
const K_MEMBER_KEY: u64 = 5;
const K_RAFT_NODE: u64 = 6;
const K_SPONSOR: u64 = 7;
const K_REPLACES: u64 = 8;
const K_ISSUED_AT_MS: u64 = 9;
const K_NOT_AFTER_MS: u64 = 10;
const KEYS: [u64; 10] = [
    K_VERSION,
    K_TRUST_DOMAIN,
    K_CLUSTER_ID,
    K_MEMBER_ID,
    K_MEMBER_KEY,
    K_RAFT_NODE,
    K_SPONSOR,
    K_REPLACES,
    K_ISSUED_AT_MS,
    K_NOT_AFTER_MS,
];

/// The approval's fields (payload keys 2-10; key 1 is the version, always 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberApproval {
    /// The verifier's trust domain.
    pub trust_domain: String,
    /// The verifier's cluster.
    pub cluster_id: [u8; 16],
    /// The candidate's `VerifierMemberId` (a new one: a replacement never reuses a member ID, CT-ID-29).
    pub member_id: [u8; 16],
    /// SHA-256 of the candidate's member-key `SubjectPublicKeyInfo` DER ([`p256_spki_sha256`]).
    pub member_key_spki_sha256: [u8; 32],
    /// The candidate's node in the journal's consensus group (never 0).
    pub raft_node: u64,
    /// The member that sponsors the candidate: a current voter of the journal.
    pub sponsor_member_id: [u8; 16],
    /// The member the candidate replaces, removed once the candidate is a voter (CT-ID-29); `None` adds a member.
    pub replaces: Option<[u8; 16]>,
    /// When it was signed, Unix ms.
    pub issued_at_ms: u64,
    /// It is refused at or after this time, Unix ms.
    pub not_after_ms: u64,
}

/// An approval that verified under the administrator key at the caller's time. Only [`verify_member_approval`]
/// builds one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMemberApproval {
    approval: MemberApproval,
    payload_digest: [u8; 32],
    /// (S5.4 P3) The COSE_Sign1 bytes that verified.
    cose: Vec<u8>,
}

impl VerifiedMemberApproval {
    /// The verified fields.
    pub fn approval(&self) -> &MemberApproval {
        &self.approval
    }
    /// SHA-256 of the signed payload's canonical bytes (not of the COSE object): the journal records it, so one
    /// approval is applied once.
    pub fn payload_digest(&self) -> [u8; 32] {
        self.payload_digest
    }
    /// (S5.4 P3) The COSE_Sign1 bytes that verified: the verifier journal's v2 admission record carries them, so every
    /// member re-verifies the approval when the record applies.
    pub fn cose_bytes(&self) -> &[u8] {
        &self.cose
    }
}

/// Why an approval was refused or could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberApprovalError {
    /// Larger than [`APPROVAL_CAP`].
    TooLarge,
    /// Not a `nvstx-dcbor-v1` COSE_Sign1, or a payload that breaks the schema; the detail names the rule.
    Malformed(&'static str),
    /// The protected content type is not [`CONTENT_TYPE`].
    WrongContentType,
    /// The algorithm is not ES256.
    UnsupportedAlg,
    /// The protected header carries a label beyond the algorithm and the content type.
    HeaderNotAllowed,
    /// The administrator key does not verify the signature.
    BadSignature,
    /// The pinned administrator key is not a P-256 uncompressed point.
    BadAdminKey,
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
    /// The signer failed or returned a signature of the wrong length.
    SignerFailed,
}

impl MemberApprovalError {
    /// The §6.1 code: an approval the administrator key does not verify (or that is no approval) is
    /// `ID_POLICY_UNAUTHORIZED` (a change without security-administrator approval); another domain or cluster is
    /// `ID_TRUST_DOMAIN_MISMATCH`; outside its window, `ID_ADMISSION_EXPIRED`.
    pub fn code(self) -> IdCode {
        match self {
            MemberApprovalError::TrustDomainMismatch => IdCode::TrustDomainMismatch,
            MemberApprovalError::NotYetValid
            | MemberApprovalError::Expired
            | MemberApprovalError::LifetimeTooLong => IdCode::AdmissionExpired,
            MemberApprovalError::TooLarge
            | MemberApprovalError::Malformed(_)
            | MemberApprovalError::WrongContentType
            | MemberApprovalError::UnsupportedAlg
            | MemberApprovalError::HeaderNotAllowed
            | MemberApprovalError::BadSignature
            | MemberApprovalError::BadAdminKey
            | MemberApprovalError::UnsupportedVersion
            | MemberApprovalError::UnknownKey
            | MemberApprovalError::SignerFailed => IdCode::PolicyUnauthorized,
        }
    }
}

impl core::fmt::Display for MemberApprovalError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} ({self:?})", self.code())
    }
}

impl std::error::Error for MemberApprovalError {}

/// The uncompressed P-256 point of a `SubjectPublicKeyInfo` DER, or `None` when it is not exactly a P-256 key.
pub fn p256_point_of_spki(spki_der: &[u8]) -> Option<[u8; 65]> {
    let point = spki_der.strip_prefix(P256_SPKI_PREFIX.as_slice())?;
    let point: [u8; 65] = point.try_into().ok()?;
    (point[0] == 0x04).then_some(point)
}

/// SHA-256 of the `SubjectPublicKeyInfo` DER of the uncompressed P-256 point `point` (a member key's digest, as an
/// approval names it).
pub fn p256_spki_sha256(point: &[u8]) -> [u8; 32] {
    let mut spki = Vec::with_capacity(P256_SPKI_PREFIX.len() + point.len());
    spki.extend_from_slice(&P256_SPKI_PREFIX);
    spki.extend_from_slice(point);
    let mut d = [0u8; 32];
    d.copy_from_slice(digest(&SHA256, &spki).as_ref());
    d
}

fn check_rules(a: &MemberApproval) -> Result<(), MemberApprovalError> {
    if a.trust_domain.is_empty() || a.trust_domain.len() > MAX_DOMAIN_LEN {
        return Err(MemberApprovalError::Malformed(
            "trust domain empty or too long",
        ));
    }
    if a.raft_node == 0 {
        return Err(MemberApprovalError::Malformed("raft node 0"));
    }
    if a.not_after_ms <= a.issued_at_ms || a.not_after_ms - a.issued_at_ms > MAX_LIFETIME_MS {
        return Err(MemberApprovalError::LifetimeTooLong);
    }
    Ok(())
}

fn encode_payload(a: &MemberApproval) -> DValue {
    let mut m = vec![
        (DValue::Uint(K_VERSION), DValue::Uint(1)),
        (
            DValue::Uint(K_TRUST_DOMAIN),
            DValue::Text(a.trust_domain.clone()),
        ),
        (
            DValue::Uint(K_CLUSTER_ID),
            DValue::Bytes(a.cluster_id.to_vec()),
        ),
        (
            DValue::Uint(K_MEMBER_ID),
            DValue::Bytes(a.member_id.to_vec()),
        ),
        (
            DValue::Uint(K_MEMBER_KEY),
            DValue::Bytes(a.member_key_spki_sha256.to_vec()),
        ),
        (DValue::Uint(K_RAFT_NODE), DValue::Uint(a.raft_node)),
        (
            DValue::Uint(K_SPONSOR),
            DValue::Bytes(a.sponsor_member_id.to_vec()),
        ),
    ];
    if let Some(r) = a.replaces {
        m.push((DValue::Uint(K_REPLACES), DValue::Bytes(r.to_vec())));
    }
    m.push((DValue::Uint(K_ISSUED_AT_MS), DValue::Uint(a.issued_at_ms)));
    m.push((DValue::Uint(K_NOT_AFTER_MS), DValue::Uint(a.not_after_ms)));
    DValue::Map(m)
}

/// Signs `a` as a v1 approval; `sign` is the security administrator's key over the Sig_structure (ECDSA P-256
/// SHA-256, fixed `r || s`). For the administrator's offline tooling and tests.
///
/// # Errors
/// [`MemberApprovalError`]: the fields break the schema, the signer fails, or the result is too large.
pub fn sign_member_approval(
    a: &MemberApproval,
    sign: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Result<Vec<u8>, MemberApprovalError> {
    check_rules(a)?;
    let mut header = Sign1Header::new(CoseAlg::Es256);
    header.content_type = Some(CONTENT_TYPE.to_owned());
    let out = sign1(&header, &encode_payload(a), EXTERNAL_AAD, sign).map_err(|e| match e {
        Sign1Error::SignerFailed | Sign1Error::SignatureLength => MemberApprovalError::SignerFailed,
        _ => MemberApprovalError::Malformed("payload not encodable"),
    })?;
    if out.len() > APPROVAL_CAP {
        return Err(MemberApprovalError::TooLarge);
    }
    Ok(out)
}

fn get(entries: &[(DValue, DValue)], key: u64) -> Option<&DValue> {
    entries.iter().find_map(|(k, v)| match k {
        DValue::Uint(n) if *n == key => Some(v),
        _ => None,
    })
}

fn need(entries: &[(DValue, DValue)], key: u64) -> Result<&DValue, MemberApprovalError> {
    get(entries, key).ok_or(MemberApprovalError::Malformed("required key missing"))
}

fn uint(entries: &[(DValue, DValue)], key: u64) -> Result<u64, MemberApprovalError> {
    match need(entries, key)? {
        DValue::Uint(n) => Ok(*n),
        _ => Err(MemberApprovalError::Malformed("expected uint")),
    }
}

fn bytes<const N: usize>(v: &DValue) -> Result<[u8; N], MemberApprovalError> {
    match v {
        DValue::Bytes(b) => b
            .as_slice()
            .try_into()
            .map_err(|_| MemberApprovalError::Malformed("bstr of the wrong length")),
        _ => Err(MemberApprovalError::Malformed("expected bstr")),
    }
}

fn decode_payload(payload: &DValue) -> Result<MemberApproval, MemberApprovalError> {
    let DValue::Map(entries) = payload else {
        return Err(MemberApprovalError::Malformed("payload not a map"));
    };
    // strict: every key is one v1 defines; nothing unknown is skipped
    for (k, _) in entries {
        match k {
            DValue::Uint(k) if KEYS.contains(k) => {}
            _ => return Err(MemberApprovalError::UnknownKey),
        }
    }
    if uint(entries, K_VERSION)? != 1 {
        return Err(MemberApprovalError::UnsupportedVersion);
    }
    let DValue::Text(trust_domain) = need(entries, K_TRUST_DOMAIN)? else {
        return Err(MemberApprovalError::Malformed("expected text"));
    };
    let a = MemberApproval {
        trust_domain: trust_domain.clone(),
        cluster_id: bytes(need(entries, K_CLUSTER_ID)?)?,
        member_id: bytes(need(entries, K_MEMBER_ID)?)?,
        member_key_spki_sha256: bytes(need(entries, K_MEMBER_KEY)?)?,
        raft_node: uint(entries, K_RAFT_NODE)?,
        sponsor_member_id: bytes(need(entries, K_SPONSOR)?)?,
        replaces: get(entries, K_REPLACES).map(bytes).transpose()?,
        issued_at_ms: uint(entries, K_ISSUED_AT_MS)?,
        not_after_ms: uint(entries, K_NOT_AFTER_MS)?,
    };
    check_rules(&a)?;
    Ok(a)
}

/// Verifies `bytes` as a v1 approval under the administrator's uncompressed P-256 point `admin_key`, for
/// `trust_domain` and `cluster_id`, at the caller's time `now_ms`. In order, first failure wins: size; the COSE object,
/// content type, algorithm and header; the signature; the payload schema; trust domain and cluster; the window.
///
/// # Errors
/// [`MemberApprovalError`]; [`MemberApprovalError::code`] gives the §6.1 code.
pub fn verify_member_approval(
    bytes: &[u8],
    admin_key: &[u8],
    trust_domain: &str,
    cluster_id: [u8; 16],
    now_ms: u64,
) -> Result<VerifiedMemberApproval, MemberApprovalError> {
    let v = verify_member_approval_record(bytes, admin_key, trust_domain, cluster_id)?;
    if now_ms < v.approval.issued_at_ms {
        return Err(MemberApprovalError::NotYetValid);
    }
    if now_ms >= v.approval.not_after_ms {
        return Err(MemberApprovalError::Expired);
    }
    Ok(v)
}

/// (S5.4 P3) Every check of [`verify_member_approval`] except the window: size, COSE object, content type, algorithm
/// and header, the signature under `admin_key`, the payload schema (the lifetime bound included), trust domain and
/// cluster. Reads no clock and takes no time, so the same bytes give the same answer on every caller: the verifier
/// journal runs it when a v2 admission record applies, on every member (the window was the proposer's check, at its
/// time).
///
/// # Errors
/// As [`verify_member_approval`], never [`MemberApprovalError::NotYetValid`] or [`MemberApprovalError::Expired`].
pub fn verify_member_approval_record(
    bytes: &[u8],
    admin_key: &[u8],
    trust_domain: &str,
    cluster_id: [u8; 16],
) -> Result<VerifiedMemberApproval, MemberApprovalError> {
    if bytes.len() > APPROVAL_CAP {
        return Err(MemberApprovalError::TooLarge);
    }
    if admin_key.len() != 65 || admin_key.first() != Some(&0x04) {
        return Err(MemberApprovalError::BadAdminKey);
    }
    let mut why = None;
    // SEAM-13 INV-ID-40: the independently authorized half of a member admission is the administrator's signature,
    // verified under the operator-pinned key alone (never a member key)
    let verified = verify1(
        bytes,
        APPROVAL_CAP,
        EXTERNAL_AAD,
        |header, tbs, signature| {
            why = if header.content_type.as_deref() != Some(CONTENT_TYPE) {
                Some(MemberApprovalError::WrongContentType)
            } else if header.alg != CoseAlg::Es256 {
                Some(MemberApprovalError::UnsupportedAlg)
            } else if !header.x5chain.is_empty() {
                Some(MemberApprovalError::HeaderNotAllowed)
            } else if UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, admin_key)
                .verify(tbs, signature)
                .is_err()
            {
                Some(MemberApprovalError::BadSignature)
            } else {
                None
            };
            why.is_none()
        },
    );
    let verified = match verified {
        Ok(v) => v,
        Err(Sign1Error::BadSignature) => {
            return Err(why.unwrap_or(MemberApprovalError::BadSignature));
        }
        Err(Sign1Error::UnknownAlg) => return Err(MemberApprovalError::UnsupportedAlg),
        Err(_) => return Err(MemberApprovalError::Malformed("not a v1 COSE_Sign1")),
    };
    let approval = decode_payload(&verified.payload)?;
    if approval.trust_domain != trust_domain || approval.cluster_id != cluster_id {
        return Err(MemberApprovalError::TrustDomainMismatch);
    }
    // verify1 decoded the payload under nvstx-dcbor-v1 (deterministic form only), so re-encoding gives the signed bytes
    let payload = nv_stx_dcbor::encode(&verified.payload)
        .map_err(|_| MemberApprovalError::Malformed("payload not encodable"))?;
    let mut d = [0u8; 32];
    d.copy_from_slice(digest(&SHA256, &payload).as_ref());
    Ok(VerifiedMemberApproval {
        approval,
        payload_digest: d,
        cose: bytes.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)] // test module; SEAM-01 §3.11

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};

    use super::*;

    const TD: &str = "prod";
    const CL: [u8; 16] = [0xC1; 16];
    const NOW: u64 = 1_000_000;

    fn key() -> EcdsaKeyPair {
        EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap()
    }

    fn approval() -> MemberApproval {
        MemberApproval {
            trust_domain: TD.to_owned(),
            cluster_id: CL,
            member_id: [0x22; 16],
            member_key_spki_sha256: [0x33; 32],
            raft_node: 2,
            sponsor_member_id: [0x11; 16],
            replaces: None,
            issued_at_ms: NOW - 1_000,
            not_after_ms: NOW + 60_000,
        }
    }

    fn signed(k: &EcdsaKeyPair, a: &MemberApproval) -> Vec<u8> {
        let rng = SystemRandom::new();
        sign_member_approval(a, |tbs| k.sign(&rng, tbs).ok().map(|s| s.as_ref().to_vec())).unwrap()
    }

    /// ALLOW: a signed approval verifies under the administrator key, with and without `replaces`, and its digest is
    /// stable across a re-signature. DENY: another key, a tampered payload byte, another domain or cluster, a time
    /// outside the window and another statement's content type are each refused with their §6.1 code.
    #[test]
    fn s54_p1_member_approval_round_trips_and_refuses_a_wrong_key_or_a_tampered_payload() {
        let admin = key();
        let pk = admin.public_key().as_ref().to_vec();
        for replaces in [None, Some([0x44; 16])] {
            let a = MemberApproval {
                replaces,
                ..approval()
            };
            let bytes = signed(&admin, &a);
            let v = verify_member_approval(&bytes, &pk, TD, CL, NOW).unwrap();
            assert_eq!(v.approval(), &a);
            // ECDSA re-signs differently; the payload digest does not change
            let again = verify_member_approval(&signed(&admin, &a), &pk, TD, CL, NOW).unwrap();
            assert_eq!(v.payload_digest(), again.payload_digest());
        }
        let bytes = signed(&admin, &approval());
        // DENY: another key
        let other = key();
        let e =
            verify_member_approval(&bytes, other.public_key().as_ref(), TD, CL, NOW).unwrap_err();
        assert_eq!(e, MemberApprovalError::BadSignature);
        assert_eq!(e.code(), IdCode::PolicyUnauthorized);
        // DENY: a tampered payload (the raft node, a uint inside the signed payload)
        let mut tampered = bytes.clone();
        let at = tampered
            .windows(2)
            .position(|w| w == [0x06, 0x02])
            .expect("key 6 = 2 in the payload");
        tampered[at + 1] = 0x03;
        let e = verify_member_approval(&tampered, &pk, TD, CL, NOW).unwrap_err();
        assert_eq!(e, MemberApprovalError::BadSignature);
        assert_eq!(e.code(), IdCode::PolicyUnauthorized);
        // DENY: another domain, another cluster
        for (td, cl) in [("dev-0123456789abcdef", CL), (TD, [0xC2; 16])] {
            let e = verify_member_approval(&bytes, &pk, td, cl, NOW).unwrap_err();
            assert_eq!(e.code(), IdCode::TrustDomainMismatch);
        }
        // DENY: outside the window
        let a = approval();
        for now in [a.issued_at_ms - 1, a.not_after_ms] {
            let e = verify_member_approval(&bytes, &pk, TD, CL, now).unwrap_err();
            assert_eq!(e.code(), IdCode::AdmissionExpired, "{now}");
        }
        // DENY: a window over a day cannot even be signed
        let long = MemberApproval {
            not_after_ms: a.issued_at_ms + MAX_LIFETIME_MS + 1,
            ..approval()
        };
        assert_eq!(
            sign_member_approval(&long, |_| None),
            Err(MemberApprovalError::LifetimeTooLong)
        );
        // DENY: not an administrator key at all
        assert_eq!(
            verify_member_approval(&bytes, &pk[1..], TD, CL, NOW),
            Err(MemberApprovalError::BadAdminKey)
        );
        // DENY: another statement's content type under the same key
        let rng = SystemRandom::new();
        let mut h = Sign1Header::new(CoseAlg::Es256);
        h.content_type = Some(crate::bootstrap::CONTENT_TYPE.to_owned());
        let foreign = sign1(&h, &encode_payload(&approval()), EXTERNAL_AAD, |tbs| {
            admin.sign(&rng, tbs).ok().map(|s| s.as_ref().to_vec())
        })
        .unwrap();
        assert_eq!(
            verify_member_approval(&foreign, &pk, TD, CL, NOW),
            Err(MemberApprovalError::WrongContentType)
        );
    }

    /// S5.4 P3, the apply-time check. ALLOW: [`verify_member_approval_record`] accepts the administrator's approval at
    /// any time (before, inside and after its window: apply takes no time), with the same digest and fields as the
    /// windowed check, and hands back the exact COSE bytes. DENY: another key, a tampered payload, another domain or
    /// cluster are refused exactly as the windowed check refuses them.
    #[test]
    fn s54_p3_the_record_check_skips_only_the_window() {
        let admin = key();
        let pk = admin.public_key().as_ref().to_vec();
        let bytes = signed(&admin, &approval());
        let windowed = verify_member_approval(&bytes, &pk, TD, CL, NOW).unwrap();
        let record = verify_member_approval_record(&bytes, &pk, TD, CL).unwrap();
        assert_eq!(record, windowed);
        assert_eq!(record.cose_bytes(), bytes.as_slice());
        // the windowed check refuses outside the window; the record check has no time input
        let a = approval();
        for now in [a.issued_at_ms - 1, a.not_after_ms] {
            assert!(verify_member_approval(&bytes, &pk, TD, CL, now).is_err());
        }
        // DENY: another key, another domain or cluster, a tampered payload
        let other = key();
        assert_eq!(
            verify_member_approval_record(&bytes, other.public_key().as_ref(), TD, CL),
            Err(MemberApprovalError::BadSignature)
        );
        for (td, cl) in [("dev-0123456789abcdef", CL), (TD, [0xC2; 16])] {
            assert_eq!(
                verify_member_approval_record(&bytes, &pk, td, cl),
                Err(MemberApprovalError::TrustDomainMismatch)
            );
        }
        let mut tampered = bytes.clone();
        let at = tampered.windows(2).position(|w| w == [0x06, 0x02]).unwrap();
        tampered[at + 1] = 0x03;
        assert_eq!(
            verify_member_approval_record(&tampered, &pk, TD, CL),
            Err(MemberApprovalError::BadSignature)
        );
    }

    /// The SPKI helpers: a P-256 SPKI round-trips through its point; anything else is refused.
    #[test]
    fn s54_p1_p256_spki_helpers() {
        let k = key();
        let point = k.public_key().as_ref();
        let mut spki = P256_SPKI_PREFIX.to_vec();
        spki.extend_from_slice(point);
        assert_eq!(
            p256_point_of_spki(&spki).map(|p| p.to_vec()),
            Some(point.to_vec())
        );
        let mut d = [0u8; 32];
        d.copy_from_slice(digest(&SHA256, &spki).as_ref());
        assert_eq!(p256_spki_sha256(point), d);
        assert_eq!(p256_point_of_spki(&spki[..spki.len() - 1]), None);
        let mut other = spki.clone();
        other[10] ^= 1;
        assert_eq!(p256_point_of_spki(&other), None);
    }
}
