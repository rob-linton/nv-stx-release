//! Generation counters (SEAM-02 §3.8): one `NonZeroU64` newtype per kind, starting at 1, advanced only by a
//! checked `next()`, never compared across kinds. `LockTokenKeyGeneration` is the one `NonZeroU32`.
//!
//! DM-CBE: 8 bytes big-endian (4 for `LockTokenKeyGeneration`); 0 is `MalformedEncoding`. Text and JSON: a decimal
//! string with no sign and no leading zeros, never a JSON number (u64 exceeds the JavaScript safe range).

use core::fmt;
use core::hash::{Hash, Hasher};
use core::marker::PhantomData;
use core::num::{NonZeroU32, NonZeroU64};
use core::str::FromStr;

use crate::canon::{Cbe, Reader, Writer};
use crate::error::DomainError;

/// One row of the §3.8 generation table.
pub trait GenKind: Copy + 'static {
    /// The generation's type name.
    const NAME: &'static str;
}

/// A generation of kind `K`.
pub struct Generation<K: GenKind>(NonZeroU64, PhantomData<fn() -> K>);

/// Parses the canonical decimal form of a positive integer up to `max`.
fn parse_decimal(s: &str, max: u64) -> Result<u64, DomainError> {
    let b = s.as_bytes();
    // Canonical decimal (§3.16): no sign, no leading zeros, digits only; 0 is never a generation.
    if b.is_empty() || b.first() == Some(&b'0') || !b.iter().all(u8::is_ascii_digit) {
        return Err(DomainError::NonCanonicalText);
    }
    s.parse::<u64>()
        .ok()
        .filter(|v| *v <= max)
        .ok_or(DomainError::NonCanonicalText)
}

impl<K: GenKind> Generation<K> {
    /// The first value, 1.
    pub const FIRST: Self = Self(NonZeroU64::MIN, PhantomData);

    /// A generation from its value; 0 gives `None` ("never assigned" is unrepresentable).
    pub const fn new(v: u64) -> Option<Self> {
        match NonZeroU64::new(v) {
            Some(n) => Some(Self(n, PhantomData)),
            None => None,
        }
    }

    /// The value.
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// The next generation.
    ///
    /// # Errors
    /// `GenerationOverflow` at `u64::MAX`; it never wraps.
    // SEAM-02 INV-DM-22: generations are checked, never wrap, and differ by kind.
    pub fn next(self) -> Result<Self, DomainError> {
        self.0
            .checked_add(1)
            .map(|n| Self(n, PhantomData))
            .ok_or(DomainError::GenerationOverflow)
    }

    /// `Ok` only when `self` is the authority's current generation.
    ///
    /// # Errors
    /// `StaleGeneration` for any other value.
    pub fn is_current(self, authority: Self) -> Result<(), DomainError> {
        if self == authority {
            Ok(())
        } else {
            Err(DomainError::StaleGeneration)
        }
    }
}

impl<K: GenKind> Clone for Generation<K> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<K: GenKind> Copy for Generation<K> {}
impl<K: GenKind> PartialEq for Generation<K> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl<K: GenKind> Eq for Generation<K> {}
impl<K: GenKind> PartialOrd for Generation<K> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl<K: GenKind> Ord for Generation<K> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}
impl<K: GenKind> Hash for Generation<K> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}
impl<K: GenKind> fmt::Display for Generation<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl<K: GenKind> fmt::Debug for Generation<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({})", K::NAME, self.0)
    }
}
impl<K: GenKind> FromStr for Generation<K> {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let v = parse_decimal(s, u64::MAX)?;
        Self::new(v).ok_or(DomainError::NonCanonicalText)
    }
}
impl<K: GenKind> Cbe for Generation<K> {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.get());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Self::new(r.u64()?).ok_or(DomainError::MalformedEncoding)
    }
}

/// The lock-token key generation (SEAM-06 OD-LK-05): 4 bytes in the lock-token layout and the SEAM-13 ring
/// `key_id`, otherwise the same rules as [`Generation`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LockTokenKeyGeneration(NonZeroU32);

impl LockTokenKeyGeneration {
    /// The first value, 1.
    pub const FIRST: Self = Self(NonZeroU32::MIN);

    /// A generation from its value; 0 gives `None`.
    pub const fn new(v: u32) -> Option<Self> {
        match NonZeroU32::new(v) {
            Some(n) => Some(Self(n)),
            None => None,
        }
    }

    /// The value.
    pub const fn get(self) -> u32 {
        self.0.get()
    }

    /// The next generation.
    ///
    /// # Errors
    /// `GenerationOverflow` at `u32::MAX`.
    pub fn next(self) -> Result<Self, DomainError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(DomainError::GenerationOverflow)
    }
}
impl fmt::Display for LockTokenKeyGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl fmt::Debug for LockTokenKeyGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LockTokenKeyGeneration({})", self.0)
    }
}
impl FromStr for LockTokenKeyGeneration {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let v = parse_decimal(s, u64::from(u32::MAX))?;
        u32::try_from(v)
            .ok()
            .and_then(Self::new)
            .ok_or(DomainError::NonCanonicalText)
    }
}
impl Cbe for LockTokenKeyGeneration {
    fn encode(&self, w: &mut Writer) {
        w.u32(self.get());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Self::new(r.u32()?).ok_or(DomainError::MalformedEncoding)
    }
}

#[cfg(feature = "serde")]
mod serde_impl {
    use super::{GenKind, Generation, LockTokenKeyGeneration};
    use core::fmt;
    use core::marker::PhantomData;
    use core::str::FromStr;

    /// A decimal-string visitor for any generation type; numbers and other JSON types are rejected.
    struct V<T>(PhantomData<T>);
    impl<T: FromStr> serde::de::Visitor<'_> for V<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a generation as a decimal string")
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<T, E> {
            v.parse().map_err(|_| {
                E::invalid_value(
                    serde::de::Unexpected::Other("a non-canonical generation"),
                    &self,
                )
            })
        }
    }

    impl<K: GenKind> serde::Serialize for Generation<K> {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_str(self)
        }
    }
    impl<'de, K: GenKind> serde::Deserialize<'de> for Generation<K> {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_str(V(PhantomData))
        }
    }
    impl serde::Serialize for LockTokenKeyGeneration {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_str(self)
        }
    }
    impl<'de> serde::Deserialize<'de> for LockTokenKeyGeneration {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_str(V(PhantomData))
        }
    }
}

/// Declares the kind markers and aliases of §3.8 rows; also records each name for the table check.
macro_rules! define_generations {
    ($($name:ident => $kind:ident),* $(,)?) => {
        $(
            #[doc = concat!("Kind marker of [`", stringify!($name), "`].")]
            #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
            pub enum $kind {}
            impl GenKind for $kind {
                const NAME: &'static str = stringify!($name);
            }
            #[doc = concat!("SEAM-02 §3.8 `", stringify!($name), "` (semantics: the row's owning seam).")]
            pub type $name = Generation<$kind>;
        )*
        /// The `u64` generation types declared here (every §3.8 row except the retired `LockGeneration` and the
        /// `u32` [`LockTokenKeyGeneration`]).
        pub const DECLARED_GENERATIONS: &[&str] = &[$(stringify!($name)),*];
    };
}

define_generations! {
    ProfileVersion => ProfileVersionGen,
    PolicyGeneration => PolicyGen,
    PipelineGeneration => PipelineGen,
    ProviderProfileGeneration => ProviderProfileGen,
    BindingGeneration => BindingGen,
    BucketGeneration => BucketGen,
    NamespaceStateGeneration => NamespaceStateGen,
    NamespaceEpoch => NamespaceEpochGen,
    ClusterEpoch => ClusterEpochGen,
    FencingCounter => FencingCounterGen,
    LockPolicyGeneration => LockPolicyGen,
    BucketLockConfigGeneration => BucketLockConfigGen,
    ProtectionGeneration => ProtectionGen,
    TimePolicyGeneration => TimePolicyGen,
    KeyPolicyGeneration => KeyPolicyGen,
    BindingSetGeneration => BindingSetGen,
    PlacementGeneration => PlacementGen,
    TopologyGeneration => TopologyGen,
    InstanceGeneration => InstanceGen,
    NodePlacementEpoch => NodePlacementEpochGen,
    IngressRevision => IngressRevisionGen,
    MembershipRevision => MembershipRevisionGen,
    EndpointGeneration => EndpointGen,
    CredentialGeneration => CredentialGen,
    AdmissionGeneration => AdmissionGen,
    KeyEpoch => KeyEpochGen,
    ConsoleBindingGeneration => ConsoleBindingGen,
    TrustBundleGeneration => TrustBundleGen,
    RevocationFeedGeneration => RevocationFeedGen,
    AdmissionPolicyGeneration => AdmissionPolicyGen,
    ReferenceSetGeneration => ReferenceSetGen,
    CollateralGeneration => CollateralGen,
    ServiceScopeGeneration => ServiceScopeGen,
    ConfigGeneration => ConfigGen,
    AllocationGeneration => AllocationGen,
    SegmentGeneration => SegmentGen,
    PartGeneration => PartGen,
    ExecutionGeneration => ExecutionGen,
    LeaseGeneration => LeaseGen,
    OwnershipGeneration => OwnershipGen,
    DevelopmentEpoch => DevelopmentEpochGen,
    LimitsGeneration => LimitsGen,
    GrantGeneration => GrantGen,
    ReconciliationGeneration => ReconciliationGen,
    AssignmentGeneration => AssignmentGen,
    PrincipalStateGeneration => PrincipalStateGen,
    RealmGeneration => RealmGen,
    ProviderGeneration => ProviderGen,
    RoleGeneration => RoleGen,
    DescriptorGeneration => DescriptorGen,
    RecoveryGeneration => RecoveryGen,
}

/// The writer fence a publication or capability carries (SEAM-02 §3.8; meaning SEAM-06 §3.3-§3.5, OD-LK-03): the
/// writer-lock identity digest, fencing counter, lock session and namespace epoch, all re-checked inside the
/// publication transaction (MVP §7 L562, L568). The same value is carried by lock tokens, capabilities and the version
/// record's `published_under`. The owner principal is checked through the lock record `session` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WriterFenceRef {
    /// SEAM-06 §3.5 canonical digest of (tenant, namespace, bucket, exact key).
    pub identity_digest: [u8; 32],
    /// The fencing counter at lock grant.
    pub fencing_counter: FencingCounter,
    /// The lock session (ID kind 0x0023 `ls`).
    pub session: crate::id::LockSessionId,
    /// The namespace epoch the lock was granted under.
    pub namespace_epoch: NamespaceEpoch,
}

impl Cbe for WriterFenceRef {
    /// `identity_digest` (32), `fencing_counter` u64, `session` (16), `namespace_epoch` u64; no struct header (SEAM-02
    /// §3.16, 0.24).
    fn encode(&self, w: &mut Writer) {
        w.raw(&self.identity_digest);
        self.fencing_counter.encode(w);
        self.session.encode(w);
        self.namespace_epoch.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            identity_digest: r.array::<32>()?,
            fencing_counter: FencingCounter::decode(r)?,
            session: crate::id::LockSessionId::decode(r)?,
            namespace_epoch: NamespaceEpoch::decode(r)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const SEAM02: &str = include_str!("../../../PLANS/architecture/seams/SEAM-02-domain-model.md");

    /// The Type column of the §3.8 table (names in backticks before the first `|`-separated scope column).
    fn table_names() -> BTreeSet<String> {
        let start = SEAM02.find("### 3.8 ").unwrap();
        let end = start + SEAM02[start..].find("### 3.9 ").unwrap();
        SEAM02[start..end]
            .lines()
            .filter(|l| l.starts_with("| `"))
            .flat_map(|l| {
                let cell = l.split('|').nth(1).unwrap_or("");
                cell.split('`')
                    .enumerate()
                    .filter(|(i, s)| i % 2 == 1 && !s.is_empty())
                    .map(|(_, s)| s.to_string())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The declared generations are exactly the §3.8 rows, minus the retired `LockGeneration` and the separately
    /// declared `u32` `LockTokenKeyGeneration`.
    #[test]
    fn ct_dm_16_declared_generations_equal_the_table() {
        let mut want = table_names();
        assert!(
            want.remove("LockGeneration"),
            "the retired row is still listed"
        );
        assert!(want.remove("LockTokenKeyGeneration"));
        let have: BTreeSet<String> = DECLARED_GENERATIONS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        assert_eq!(
            have.len(),
            DECLARED_GENERATIONS.len(),
            "no duplicate declaration"
        );
        assert_eq!(have, want);
    }

    #[test]
    fn ct_dm_16_next_is_checked_and_never_wraps() {
        assert_eq!(NamespaceEpoch::FIRST.get(), 1);
        assert_eq!(NamespaceEpoch::FIRST.next().map(Generation::get), Ok(2));
        let max = NamespaceEpoch::new(u64::MAX).unwrap();
        assert_eq!(max.next(), Err(DomainError::GenerationOverflow));
        assert!(NamespaceEpoch::new(0).is_none());
        let lt = LockTokenKeyGeneration::new(u32::MAX).unwrap();
        assert_eq!(lt.next(), Err(DomainError::GenerationOverflow));
        assert_eq!(
            LockTokenKeyGeneration::FIRST
                .next()
                .map(LockTokenKeyGeneration::get),
            Ok(2)
        );
    }

    #[test]
    fn is_current_rejects_any_other_value() {
        let a = KeyPolicyGeneration::new(5).unwrap();
        assert_eq!(a.is_current(a), Ok(()));
        assert_eq!(
            a.is_current(a.next().unwrap()),
            Err(DomainError::StaleGeneration)
        );
        assert_eq!(
            a.next().unwrap().is_current(a),
            Err(DomainError::StaleGeneration)
        );
    }

    #[test]
    fn ct_dm_16_decimal_text_is_canonical_only() {
        assert_eq!(
            "42".parse::<DevelopmentEpoch>().map(Generation::get),
            Ok(42)
        );
        assert_eq!(
            "18446744073709551615"
                .parse::<RecoveryGeneration>()
                .map(Generation::get),
            Ok(u64::MAX)
        );
        for bad in [
            "0",
            "01",
            "+1",
            "-1",
            "",
            " 1",
            "1 ",
            "18446744073709551616",
            "1e3",
            "0x10",
        ] {
            assert_eq!(
                bad.parse::<RecoveryGeneration>(),
                Err(DomainError::NonCanonicalText),
                "{bad:?}"
            );
        }
        assert_eq!(
            "4294967295"
                .parse::<LockTokenKeyGeneration>()
                .map(LockTokenKeyGeneration::get),
            Ok(u32::MAX)
        );
        assert_eq!(
            "4294967296".parse::<LockTokenKeyGeneration>(),
            Err(DomainError::NonCanonicalText)
        );
    }

    #[test]
    fn ct_dm_16_json_is_a_decimal_string() {
        let g = AdmissionGeneration::new(u64::MAX).unwrap();
        assert_eq!(
            serde_json::to_string(&g).unwrap(),
            "\"18446744073709551615\""
        );
        assert_eq!(
            serde_json::from_str::<AdmissionGeneration>("\"7\"")
                .map(Generation::get)
                .unwrap(),
            7
        );
        for bad in ["7", "null", "\"07\"", "\"0\"", "[7]", "{\"g\":7}"] {
            assert!(
                serde_json::from_str::<AdmissionGeneration>(bad).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn ct_dm_22_cbe_is_big_endian_and_rejects_zero() {
        let g = InstanceGeneration::new(0x0102_0304_0506_0708).unwrap();
        assert_eq!(g.to_cbe_vec(), [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(
            InstanceGeneration::from_cbe_slice(&[1, 2, 3, 4, 5, 6, 7, 8]),
            Ok(g)
        );
        assert_eq!(
            InstanceGeneration::from_cbe_slice(&[0; 8]),
            Err(DomainError::MalformedEncoding)
        );
        assert_eq!(
            InstanceGeneration::from_cbe_slice(&[0; 7]),
            Err(DomainError::MalformedEncoding)
        );
        let lt = LockTokenKeyGeneration::new(3).unwrap();
        assert_eq!(lt.to_cbe_vec(), [0, 0, 0, 3]);
        assert_eq!(
            LockTokenKeyGeneration::from_cbe_slice(&[0; 4]),
            Err(DomainError::MalformedEncoding)
        );
    }
}
