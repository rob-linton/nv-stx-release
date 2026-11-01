//! Entity identifiers (SEAM-02 §3.2): 16 random bytes from the issuing authority, typed by kind.
//!
//! Text form `<prefix>_<26 lowercase Crockford base32>` of the 130-bit big-endian value whose top 2 bits are zero,
//! so the first digit is `0`-`7`; only that spelling is accepted. All-zero is invalid. A random ID is never proof
//! of ownership or authorization (MVP §6 L413). Kind codes and prefixes are append-only; each kind's meaning is
//! the seam named in the §3.2 "Semantics" column.

use core::fmt;
use core::hash::{Hash, Hasher};
use core::marker::PhantomData;
use core::str::FromStr;

use crate::canon::{Cbe, Reader, Writer};
use crate::error::DomainError;

/// Lowercase Crockford base32 (no `i`, `l`, `o`, `u`).
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
/// Base32 digits of the 130-bit value.
const DIGITS: usize = 26;
/// Draws `generate` makes before giving up on an all-zero source.
#[cfg(any(feature = "mint-ids", test))]
const MAX_DRAWS: usize = 4;

/// The 16 raw bytes of an identifier; never all-zero.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id128([u8; 16]);

impl fmt::Debug for Id128 {
    /// Lowercase hex of the 16 bytes (an ID is not secret; its kind is unknown here, so no prefix).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Id128({:032x})", u128::from_be_bytes(self.0))
    }
}

impl Id128 {
    /// Accepts any non-zero value.
    ///
    /// # Errors
    /// `InvalidId` for all-zero (SEAM-02 §3.2 reserved value).
    pub const fn from_bytes(b: [u8; 16]) -> Result<Self, DomainError> {
        if u128::from_be_bytes(b) == 0 {
            return Err(DomainError::InvalidId);
        }
        Ok(Self(b))
    }

    /// The raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// One row of the §3.2 ID-kind registry.
pub trait IdKind: Copy + 'static {
    /// Text prefix, unique in the registry.
    const PREFIX: &'static str;
    /// Stable kind code used in scoped tokens and fixtures.
    const KIND_CODE: u16;
    /// Rust type name, unique in the registry.
    const NAME: &'static str;
}

/// Entropy for [`TypedId::generate`], implemented by the caller over the OS CSPRNG (getrandom or aws-lc-rs).
/// A crate trait rather than `rand_core`: `rand_core` 0.6 contains `unsafe` and is not `[pure]` (SEAM-02 §3.2).
pub trait IdEntropy {
    /// Fills `out` with fresh random bytes.
    ///
    /// # Errors
    /// Whatever the source reports; `generate` passes it through.
    fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError>;
}

/// An identifier of kind `K`; kinds never convert into each other.
pub struct TypedId<K: IdKind>(Id128, PhantomData<fn() -> K>);

impl<K: IdKind> TypedId<K> {
    /// An identifier from raw bytes (for decoding); all-zero is rejected.
    ///
    /// # Errors
    /// `InvalidId` for all-zero.
    pub const fn from_bytes(b: [u8; 16]) -> Result<Self, DomainError> {
        match Id128::from_bytes(b) {
            Ok(id) => Ok(Self(id, PhantomData)),
            Err(e) => Err(e),
        }
    }

    /// The raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// A fresh identifier from the caller's CSPRNG. Only the authorities SEAM-01 `layers.toml` `[mint]` and
    /// `[mint.kinds]` name may enable `mint-ids` (OD-DM-17); everyone else gets IDs from the kernel.
    ///
    /// # Errors
    /// The entropy source's error, or `InvalidId` if it returned only zeros [`MAX_DRAWS`] times.
    #[cfg(feature = "mint-ids")]
    pub fn generate(entropy: &mut impl IdEntropy) -> Result<Self, DomainError> {
        draw(entropy).map(|id| Self(id, PhantomData))
    }

    /// The canonical text form (same as `Display`).
    pub fn to_text(&self) -> String {
        self.to_string()
    }

    /// Parses the canonical text form only.
    ///
    /// # Errors
    /// `NonCanonicalText` for any other spelling; `InvalidId` for the all-zero value.
    pub fn parse_text(s: &str) -> Result<Self, DomainError> {
        s.parse()
    }
}

/// The draw loop behind `generate`, outside the feature gate so it is tested without enabling `mint-ids`.
// SEAM-02 INV-DM-24: IDs are random and never all-zero; a source that keeps returning zeros is an error, not a loop.
#[cfg(any(feature = "mint-ids", test))]
pub(crate) fn draw(entropy: &mut impl IdEntropy) -> Result<Id128, DomainError> {
    let mut b = [0u8; 16];
    for _ in 0..MAX_DRAWS {
        entropy.fill(&mut b)?;
        if let Ok(id) = Id128::from_bytes(b) {
            return Ok(id);
        }
    }
    Err(DomainError::InvalidId)
}

impl<K: IdKind> Clone for TypedId<K> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<K: IdKind> Copy for TypedId<K> {}
impl<K: IdKind> PartialEq for TypedId<K> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl<K: IdKind> Eq for TypedId<K> {}
impl<K: IdKind> PartialOrd for TypedId<K> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl<K: IdKind> Ord for TypedId<K> {
    /// Byte-wise order of the 16 bytes (SEAM-02 §3.2 canonical binary form).
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}
impl<K: IdKind> Hash for TypedId<K> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl<K: IdKind> fmt::Display for TypedId<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = u128::from_be_bytes(*self.as_bytes());
        let mut digits = [0u8; DIGITS];
        // 130 bits = 2 zero bits + 128: the first digit holds the top 3 bits, the next 25 five bits each.
        for (i, d) in digits.iter_mut().enumerate() {
            let shift = 125 - 5 * i as u32;
            let mask = if i == 0 { 0x07 } else { 0x1f };
            *d = ALPHABET[((v >> shift) & mask) as usize];
        }
        f.write_str(K::PREFIX)?;
        f.write_str("_")?;
        // Only ALPHABET bytes were written, so this is ASCII.
        f.write_str(core::str::from_utf8(&digits).map_err(|_| fmt::Error)?)
    }
}

impl<K: IdKind> fmt::Debug for TypedId<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

const fn digit_value(c: u8) -> Option<u8> {
    let mut i = 0;
    while i < ALPHABET.len() {
        if ALPHABET[i] == c {
            return Some(i as u8);
        }
        i += 1;
    }
    None
}

impl<K: IdKind> FromStr for TypedId<K> {
    type Err = DomainError;

    /// Exactly `<K::PREFIX>_` plus 26 lowercase Crockford digits with a first digit of `0`-`7`. Uppercase, the
    /// letters `i l o u`, another prefix, padding and any other length are `NonCanonicalText`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let rest = s
            .strip_prefix(K::PREFIX)
            .and_then(|r| r.strip_prefix('_'))
            .ok_or(DomainError::NonCanonicalText)?;
        let b = rest.as_bytes();
        if b.len() != DIGITS {
            return Err(DomainError::NonCanonicalText);
        }
        let mut v: u128 = 0;
        for (i, c) in b.iter().enumerate() {
            let d = digit_value(*c).ok_or(DomainError::NonCanonicalText)?;
            if i == 0 {
                // The top 2 of the 130 bits are zero (§3.2), so the first digit is 0-7.
                if d > 7 {
                    return Err(DomainError::NonCanonicalText);
                }
                v = u128::from(d);
            } else {
                v = (v << 5) | u128::from(d);
            }
        }
        Self::from_bytes(v.to_be_bytes())
    }
}

impl<K: IdKind> Cbe for TypedId<K> {
    /// The 16 raw bytes; the kind is implied by position (SEAM-02 §3.16).
    fn encode(&self, w: &mut Writer) {
        w.raw(self.as_bytes());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Self::from_bytes(r.array()?).map_err(|_| DomainError::InvalidId)
    }
}

#[cfg(feature = "serde")]
impl<K: IdKind> serde::Serialize for TypedId<K> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

#[cfg(feature = "serde")]
impl<'de, K: IdKind> serde::Deserialize<'de> for TypedId<K> {
    /// Only the canonical text string; the rejected input is not echoed.
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<K>(PhantomData<K>);
        impl<K: IdKind> serde::de::Visitor<'_> for V<K> {
            type Value = TypedId<K>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a canonical {} identifier string", K::NAME)
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<TypedId<K>, E> {
                v.parse().map_err(|_| {
                    E::invalid_value(
                        serde::de::Unexpected::Other("a non-canonical identifier"),
                        &self,
                    )
                })
            }
        }
        d.deserialize_str(V(PhantomData))
    }
}

/// Declares a kind marker and `pub type $name = TypedId<$kind>`.
macro_rules! define_id {
    ($(#[$doc:meta])* $name:ident, $kind:ident, $prefix:literal, $code:literal) => {
        #[doc = concat!("Kind marker of [`", stringify!($name), "`].")]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $kind {}
        impl IdKind for $kind {
            const PREFIX: &'static str = $prefix;
            const KIND_CODE: u16 = $code;
            const NAME: &'static str = stringify!($name);
        }
        $(#[$doc])*
        pub type $name = TypedId<$kind>;
    };
}

// The §3.2 rows declared so far (each cross-checked against SEAM-02 §3.2, SEAM-15 §3.3 and SEAM-22 §3.4 by the
// tests below). Semantics: DM unless noted.
define_id!(/// Tenant (DM).
    TenantId, TenantKind, "tn", 0x0001);
define_id!(/// Namespace (DM).
    NamespaceId, NamespaceKind, "ns", 0x0002);
define_id!(/// Encryption/dedup security domain (DM).
    SecurityDomainId, SecurityDomainKind, "sd", 0x000C);
define_id!(/// A bucket's creation-time encryption profile (DM).
    BucketEncryptionProfileId, BucketEncryptionProfileKind, "be", 0x000E);
define_id!(/// One BlueField card running nv-stx (semantics SEAM-11 / SEAM-13).
    NodeId, NodeKind, "nd", 0x0010);
define_id!(/// An admission result (semantics SEAM-13).
    AdmissionId, AdmissionKind, "ad", 0x0019);
define_id!(/// One service-role instance per `(NodeId, ServiceRole)` assignment (semantics SEAM-11).
    InstanceId, InstanceKind, "is", 0x002B);
define_id!(/// A logical key lineage (semantics SEAM-15).
    KeyId, KeyKind, "ky", 0x0060);
define_id!(/// One lease grant (semantics SEAM-15).
    LeaseId, LeaseKind, "kl", 0x0061);
define_id!(/// One key authority (semantics SEAM-15).
    KeyAuthorityId, KeyAuthorityKind, "ka", 0x0062);
define_id!(/// Client request identity for idempotent retry (semantics SEAM-15).
    KeyRequestId, KeyRequestKind, "kq", 0x0063);
define_id!(/// A namespace's key hierarchy root reference (semantics SEAM-15).
    KeyHierarchyId, KeyHierarchyKind, "kh", 0x0064);
define_id!(/// One member of a KMS authority (semantics SEAM-22).
    KmsMemberId, KmsMemberKind, "km", 0x0070);
define_id!(/// One admitted custody-provider instance (semantics SEAM-22).
    CustodyProviderId, CustodyProviderKind, "kv", 0x0071);
define_id!(/// One enrolled recovery officer (semantics SEAM-22).
    OfficerId, OfficerKind, "ko", 0x0072);
define_id!(/// One KMS backup bundle (semantics SEAM-22).
    KmsBackupId, KmsBackupKind, "kb", 0x0073);
define_id!(/// One approval request (semantics SEAM-22).
    KmsApprovalId, KmsApprovalKind, "kx", 0x0074);
define_id!(/// One unseal, share-delivery or recovery-test ceremony (semantics SEAM-22).
    CeremonyId, CeremonyKind, "kc", 0x0075);
define_id!(/// One rewrap campaign after rotation (semantics SEAM-22).
    RewrapCampaignId, RewrapCampaignKind, "kz", 0x0076);
define_id!(/// One attestation challenge (semantics SEAM-13).
    ChallengeId, ChallengeKind, "ac", 0x00E0);
define_id!(/// One received evidence bundle (semantics SEAM-13).
    EvidenceId, EvidenceKind, "ev", 0x00E1);
define_id!(/// An approved reference-value set (semantics SEAM-13).
    ReferenceSetId, ReferenceSetKind, "rs", 0x00E2);
define_id!(/// An admission policy document (semantics SEAM-13).
    AdmissionPolicyId, AdmissionPolicyKind, "ap", 0x00E3);
define_id!(/// An issued certificate record; the serial is separate (semantics SEAM-13).
    IssuedCertId, IssuedCertKind, "sc", 0x00E4);
define_id!(/// A verifier member (semantics SEAM-13).
    VerifierMemberId, VerifierMemberKind, "vm", 0x00E5);
define_id!(/// A revocation entry (semantics SEAM-13).
    RevocationId, RevocationKind, "rx", 0x00E6);
define_id!(/// A trust bundle lineage (semantics SEAM-13).
    TrustBundleId, TrustBundleKind, "tb", 0x00E7);

/// `(code, prefix, name)` of every kind declared here, in code order.
pub const DECLARED_KINDS: &[(u16, &str, &str)] = &[
    (TenantKind::KIND_CODE, TenantKind::PREFIX, TenantKind::NAME),
    (
        NamespaceKind::KIND_CODE,
        NamespaceKind::PREFIX,
        NamespaceKind::NAME,
    ),
    (
        SecurityDomainKind::KIND_CODE,
        SecurityDomainKind::PREFIX,
        SecurityDomainKind::NAME,
    ),
    (
        BucketEncryptionProfileKind::KIND_CODE,
        BucketEncryptionProfileKind::PREFIX,
        BucketEncryptionProfileKind::NAME,
    ),
    (NodeKind::KIND_CODE, NodeKind::PREFIX, NodeKind::NAME),
    (
        AdmissionKind::KIND_CODE,
        AdmissionKind::PREFIX,
        AdmissionKind::NAME,
    ),
    (
        InstanceKind::KIND_CODE,
        InstanceKind::PREFIX,
        InstanceKind::NAME,
    ),
    (KeyKind::KIND_CODE, KeyKind::PREFIX, KeyKind::NAME),
    (LeaseKind::KIND_CODE, LeaseKind::PREFIX, LeaseKind::NAME),
    (
        KeyAuthorityKind::KIND_CODE,
        KeyAuthorityKind::PREFIX,
        KeyAuthorityKind::NAME,
    ),
    (
        KeyRequestKind::KIND_CODE,
        KeyRequestKind::PREFIX,
        KeyRequestKind::NAME,
    ),
    (
        KeyHierarchyKind::KIND_CODE,
        KeyHierarchyKind::PREFIX,
        KeyHierarchyKind::NAME,
    ),
    (
        KmsMemberKind::KIND_CODE,
        KmsMemberKind::PREFIX,
        KmsMemberKind::NAME,
    ),
    (
        CustodyProviderKind::KIND_CODE,
        CustodyProviderKind::PREFIX,
        CustodyProviderKind::NAME,
    ),
    (
        OfficerKind::KIND_CODE,
        OfficerKind::PREFIX,
        OfficerKind::NAME,
    ),
    (
        KmsBackupKind::KIND_CODE,
        KmsBackupKind::PREFIX,
        KmsBackupKind::NAME,
    ),
    (
        KmsApprovalKind::KIND_CODE,
        KmsApprovalKind::PREFIX,
        KmsApprovalKind::NAME,
    ),
    (
        CeremonyKind::KIND_CODE,
        CeremonyKind::PREFIX,
        CeremonyKind::NAME,
    ),
    (
        RewrapCampaignKind::KIND_CODE,
        RewrapCampaignKind::PREFIX,
        RewrapCampaignKind::NAME,
    ),
    (
        ChallengeKind::KIND_CODE,
        ChallengeKind::PREFIX,
        ChallengeKind::NAME,
    ),
    (
        EvidenceKind::KIND_CODE,
        EvidenceKind::PREFIX,
        EvidenceKind::NAME,
    ),
    (
        ReferenceSetKind::KIND_CODE,
        ReferenceSetKind::PREFIX,
        ReferenceSetKind::NAME,
    ),
    (
        AdmissionPolicyKind::KIND_CODE,
        AdmissionPolicyKind::PREFIX,
        AdmissionPolicyKind::NAME,
    ),
    (
        IssuedCertKind::KIND_CODE,
        IssuedCertKind::PREFIX,
        IssuedCertKind::NAME,
    ),
    (
        VerifierMemberKind::KIND_CODE,
        VerifierMemberKind::PREFIX,
        VerifierMemberKind::NAME,
    ),
    (
        RevocationKind::KIND_CODE,
        RevocationKind::PREFIX,
        RevocationKind::NAME,
    ),
    (
        TrustBundleKind::KIND_CODE,
        TrustBundleKind::PREFIX,
        TrustBundleKind::NAME,
    ),
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const SEAM02: &str = include_str!("../../../PLANS/architecture/seams/SEAM-02-domain-model.md");
    const SEAM15: &str = include_str!("../../../PLANS/architecture/seams/SEAM-15-key-provider.md");
    const SEAM22: &str = include_str!("../../../PLANS/architecture/seams/SEAM-22-kms-service.md");
    const SEAM13: &str =
        include_str!("../../../PLANS/architecture/seams/SEAM-13-service-identity.md");

    /// `(code, prefix, name)` rows of the form "| 0x0001 | `tn` | `TenantId` |" in a seam document.
    fn rows(doc: &str) -> Vec<(u16, String, String)> {
        doc.lines()
            .filter_map(|l| {
                let c: Vec<&str> = l.split('|').map(str::trim).collect();
                let code = u16::from_str_radix(c.get(1)?.strip_prefix("0x")?, 16).ok()?;
                let prefix = c.get(2)?.strip_prefix('`')?.strip_suffix('`')?;
                let name = c.get(3)?.strip_prefix('`')?.strip_suffix('`')?;
                (prefix.len() == 2 && name.ends_with("Id"))
                    .then(|| (code, prefix.into(), name.into()))
            })
            .collect()
    }

    /// CT-DM-26 (unit half) and the cross-seam oracle: each declared kind matches its registry row, in SEAM-02 §3.2
    /// for the DM-range kinds and in the owning seam's table for the KEY (SEAM-15 §3.3), KMS (SEAM-22 §3.4) and ID
    /// (SEAM-13 §3.3) kinds, whose SEAM-02 row is a range summary that is also checked; codes, prefixes and names are
    /// unique.
    #[test]
    fn ct_dm_26_declared_kinds_match_the_registries() {
        let dm = rows(SEAM02);
        let owned: Vec<_> = rows(SEAM15)
            .into_iter()
            .chain(rows(SEAM22))
            .chain(rows(SEAM13))
            .collect();
        let range_owned =
            |code: u16| (0x0060..=0x007F).contains(&code) || (0x00E0..=0x00EF).contains(&code);
        for &(code, prefix, name) in DECLARED_KINDS {
            let src = if range_owned(code) { &owned } else { &dm };
            assert!(
                src.iter()
                    .any(|(c, p, n)| *c == code && p == prefix && n == name),
                "{name} ({code:#06x}, `{prefix}`) is not a registry row"
            );
            if range_owned(code) {
                let needle = format!("0x{code:04X} `{name}`");
                assert!(
                    SEAM02.contains(&needle),
                    "SEAM-02 §3.2 range row lacks {needle}"
                );
                assert!(
                    SEAM02.contains(&format!("`{prefix}`")),
                    "SEAM-02 §3.2 lacks prefix {prefix}"
                );
            }
        }
        let codes: BTreeSet<_> = DECLARED_KINDS.iter().map(|k| k.0).collect();
        let prefixes: BTreeSet<_> = DECLARED_KINDS.iter().map(|k| k.1).collect();
        let names: BTreeSet<_> = DECLARED_KINDS.iter().map(|k| k.2).collect();
        assert_eq!(codes.len(), DECLARED_KINDS.len());
        assert_eq!(prefixes.len(), DECLARED_KINDS.len());
        assert_eq!(names.len(), DECLARED_KINDS.len());
        assert!(!codes.contains(&0));
    }

    #[test]
    fn ct_dm_02_all_zero_is_rejected_and_text_round_trips() {
        assert_eq!(TenantId::from_bytes([0; 16]), Err(DomainError::InvalidId));
        let max = TenantId::from_bytes([0xff; 16]).unwrap();
        assert_eq!(max.to_text(), "tn_7zzzzzzzzzzzzzzzzzzzzzzzzz");
        assert_eq!(TenantId::parse_text(&max.to_text()), Ok(max));
        let one = NamespaceId::from_bytes(1u128.to_be_bytes()).unwrap();
        assert_eq!(one.to_string(), "ns_00000000000000000000000001");
        assert_eq!(format!("{one:?}"), one.to_string());
        assert_eq!(
            TenantId::parse_text("tn_00000000000000000000000000"),
            Err(DomainError::InvalidId)
        );
    }

    #[test]
    fn ct_dm_02_kinds_do_not_mix_and_prefix_is_checked() {
        let t = TenantId::from_bytes([7; 16]).unwrap();
        // The same digits under another kind's prefix are rejected.
        let as_ns = t.to_text().replacen("tn_", "ns_", 1);
        assert_eq!(
            TenantId::parse_text(&as_ns),
            Err(DomainError::NonCanonicalText)
        );
        assert!(NamespaceId::parse_text(&as_ns).is_ok());
    }

    struct Fixed(Vec<[u8; 16]>);
    impl IdEntropy for Fixed {
        fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> {
            *out = if self.0.is_empty() {
                [0; 16]
            } else {
                self.0.remove(0)
            };
            Ok(())
        }
    }

    /// CT-DM-02: generated IDs are non-zero; a zero draw is retried; a source that only returns zeros is an error
    /// after a bounded number of draws, never an endless loop.
    #[test]
    fn ct_dm_02_draw_rejects_zero_and_is_bounded() {
        assert_eq!(
            draw(&mut Fixed(vec![[0; 16], [5; 16]])).map(|i| *i.as_bytes()),
            Ok([5; 16])
        );
        assert_eq!(draw(&mut Fixed(vec![])), Err(DomainError::InvalidId));
        struct Failing;
        impl IdEntropy for Failing {
            fn fill(&mut self, _: &mut [u8; 16]) -> Result<(), DomainError> {
                Err(DomainError::MalformedEncoding)
            }
        }
        assert_eq!(draw(&mut Failing), Err(DomainError::MalformedEncoding));
    }

    #[test]
    fn ct_dm_22_cbe_is_16_raw_bytes() {
        let id = KmsMemberId::from_bytes([0xab; 16]).unwrap();
        assert_eq!(id.to_cbe_vec(), vec![0xab; 16]);
        assert_eq!(KmsMemberId::from_cbe_slice(&[0xab; 16]), Ok(id));
        assert_eq!(
            KmsMemberId::from_cbe_slice(&[0; 16]),
            Err(DomainError::InvalidId)
        );
        assert_eq!(
            KmsMemberId::from_cbe_slice(&[0xab; 15]),
            Err(DomainError::MalformedEncoding)
        );
        assert_eq!(
            KmsMemberId::from_cbe_slice(&[0xab; 17]),
            Err(DomainError::MalformedEncoding)
        );
    }
}
