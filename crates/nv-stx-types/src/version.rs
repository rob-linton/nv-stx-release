//! Object version types (SEAM-02 §3.4): the publication sequence `VersionSeq`, the public S3 `versionId`
//! (`PublicVersionId`, with its decoded `VersionToken`), the request-side `PublicVersionSelector` and `VersionKind`.
//!
//! `InternalGenerationId` (kind `gn`) is the identity of a publication and lives in [`crate::id`]. A public
//! `versionId` is only an alias resolved under the exact `(namespace, bucket, key)`: it is never a cache, pin or
//! capability key, so [`PublicVersionId`] and [`PublicVersionSelector`] have no `Hash` impl (INV-DM-06, CT-DM-06).
//!
//! ```compile_fail
//! fn needs_hash<T: core::hash::Hash>() {}
//! needs_hash::<nv_stx_types::PublicVersionId>();
//! ```
//!
//! ```compile_fail
//! fn needs_hash<T: core::hash::Hash>() {}
//! needs_hash::<nv_stx_types::PublicVersionSelector>();
//! ```
//!
//! The internal generation is hashable, which is what a cache or pin keys by:
//!
//! ```
//! fn needs_hash<T: core::hash::Hash>() {}
//! needs_hash::<nv_stx_types::id::InternalGenerationId>();
//! ```

use core::fmt;
use core::num::NonZeroU64;
use core::str::FromStr;

use crate::canon::{Cbe, Reader, Writer};
use crate::error::DomainError;
use crate::id::InternalGenerationId;

/// The publication sequence of a version or delete marker: strictly increasing per `(bucket, key)`, assigned inside
/// the publication transaction as `head.last_seq + 1`; it orders versions newest-first and tells successive `null`
/// versions apart (SEAM-02 §3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VersionSeq(NonZeroU64);

impl VersionSeq {
    /// The first value, 1.
    pub const FIRST: Self = Self(NonZeroU64::MIN);

    /// A sequence value; `None` for 0.
    pub const fn new(v: u64) -> Option<Self> {
        match NonZeroU64::new(v) {
            Some(n) => Some(Self(n)),
            None => None,
        }
    }

    /// The value.
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// The next value; `None` at `u64::MAX`.
    // SEAM-02 INV-DM-21: checked arithmetic, never a wrap or a reused sequence value
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(n) => Some(Self(n)),
            None => None,
        }
    }
}

impl Cbe for VersionSeq {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.get());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Self::new(r.u64()?).ok_or(DomainError::MalformedEncoding)
    }
}

/// The decoded token of a versioned public `versionId`: the bytes of the publication's `InternalGenerationId`
/// (OD-DM-02 (a)). It is a candidate, never an authority: resolution checks it against the version record found under
/// the request's own `(namespace, bucket, exact key)`, so a token copied from another key, bucket or namespace resolves
/// to `NoSuchVersion` (SEAM-02 §3.4).
// SEAM-02 INV-DM-06 OD-DM-02: a candidate alias, not an identity; not `Hash`, and only resolution under the exact key
// turns it into a version
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionToken(InternalGenerationId);

impl VersionToken {
    /// The token of a publication's generation (the S3 `versionId` of a version in an `Enabled` bucket).
    pub const fn of(generation: InternalGenerationId) -> Self {
        Self(generation)
    }

    /// The candidate generation, to be checked under the exact key before use.
    pub const fn generation(&self) -> InternalGenerationId {
        self.0
    }
}

/// The text form of the null version.
const NULL_TEXT: &str = "null";
/// The lead character of a versioned `versionId`: `1` followed by the 26 base32 digits of the generation ID.
const VERSIONED_LEAD: char = '1';

/// The public S3 `versionId` of a version: `null`, or `1` followed by the 26-character base32 of the generation ID
/// (27 characters; SEAM-02 §3.4, §3.16; OD-DM-02 (a)).
// SEAM-02 INV-DM-06: an S3 alias only; deliberately not `Hash`, so it can never become a cache, pin or capability key
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicVersionId {
    /// The `null` version of an unversioned or versioning-suspended bucket.
    Null,
    /// The version of a publication in a versioning-enabled bucket.
    Versioned(VersionToken),
}

impl fmt::Display for PublicVersionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str(NULL_TEXT),
            Self::Versioned(t) => {
                // The generation's canonical text is `gn_` plus the 26 digits; the versionId keeps only the digits.
                let text = t.generation().to_text();
                let digits = text.strip_prefix("gn_").ok_or(fmt::Error)?;
                write!(f, "{VERSIONED_LEAD}{digits}")
            }
        }
    }
}

impl FromStr for PublicVersionId {
    type Err = DomainError;

    /// Exactly `null`, or `1` plus 26 lowercase Crockford digits with a first digit of `0`-`7` (the generation ID's
    /// canonical digits). Any other spelling is `NonCanonicalText`; the all-zero generation is `InvalidId`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == NULL_TEXT {
            return Ok(Self::Null);
        }
        let digits = s
            .strip_prefix(VERSIONED_LEAD)
            .ok_or(DomainError::NonCanonicalText)?;
        // One codec: the generation ID's own canonical parser decides the digits.
        let generation: InternalGenerationId = format!("gn_{digits}").parse()?;
        Ok(Self::Versioned(VersionToken::of(generation)))
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for PublicVersionId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for PublicVersionId {
    /// Only the canonical text string, borrowed or owned; the rejected input is not echoed.
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = PublicVersionId;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a canonical versionId string (`null` or `1` plus 26 base32 digits)")
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
                s.parse().map_err(E::custom)
            }
        }
        d.deserialize_str(V)
    }
}

/// Which version a request names: the current one, the `null` version, or one public `versionId` (SEAM-02 §3.4).
/// The input to resolution, never a resolved identity.
// SEAM-02 INV-DM-06: not `Hash`, like the `PublicVersionId` it carries
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicVersionSelector {
    /// No `versionId`: the current version.
    Current,
    /// `versionId=null`.
    Null,
    /// A versioned `versionId` (SEAM-02 0.9: the token itself, so `Null` has one spelling only).
    Id(VersionToken),
}

impl PublicVersionSelector {
    /// The selector for an S3 `versionId` query parameter: absent is `Current`, `null` is `Null`, any other value
    /// must be a canonical versioned `versionId`.
    ///
    /// # Errors
    /// The [`PublicVersionId`] parse error for any other spelling.
    pub fn from_version_id_param(param: Option<&str>) -> Result<Self, DomainError> {
        match param {
            None => Ok(Self::Current),
            Some(s) => match s.parse::<PublicVersionId>()? {
                PublicVersionId::Null => Ok(Self::Null),
                PublicVersionId::Versioned(t) => Ok(Self::Id(t)),
            },
        }
    }
}

/// Whether a published version is an object or a delete marker (SEAM-02 §3.4; S3 semantics are SEAM-07's).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VersionKind {
    /// An object version with a manifest.
    Object,
    /// A delete marker (no manifest, no logical length).
    DeleteMarker,
}

impl Cbe for VersionToken {
    /// The generation's 16 bytes; an all-zero generation is `InvalidId` (SEAM-02 §3.4, 0.9).
    fn encode(&self, w: &mut Writer) {
        self.0.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self(InternalGenerationId::decode(r)?))
    }
}

// SEAM-02 INV-DM-42: one encoding per value; `0x0000` and every unlisted variant code are refused, never mapped
impl Cbe for VersionKind {
    fn encode(&self, w: &mut Writer) {
        w.u16(match self {
            Self::Object => 0x0001,
            Self::DeleteMarker => 0x0002,
        });
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        match r.u16()? {
            0x0001 => Ok(Self::Object),
            0x0002 => Ok(Self::DeleteMarker),
            _ => Err(DomainError::MalformedEncoding),
        }
    }
}

// SEAM-02 INV-DM-42: one encoding per value; unlisted variant codes are refused
impl Cbe for PublicVersionId {
    fn encode(&self, w: &mut Writer) {
        match self {
            Self::Null => w.u16(0x0001),
            Self::Versioned(t) => {
                w.u16(0x0002);
                t.encode(w);
            }
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        match r.u16()? {
            0x0001 => Ok(Self::Null),
            0x0002 => Ok(Self::Versioned(VersionToken::decode(r)?)),
            _ => Err(DomainError::MalformedEncoding),
        }
    }
}

// SEAM-02 INV-DM-42: one encoding per value, and `Null` has one spelling (`Id` carries a token, never `Null`)
impl Cbe for PublicVersionSelector {
    fn encode(&self, w: &mut Writer) {
        match self {
            Self::Current => w.u16(0x0001),
            Self::Null => w.u16(0x0002),
            Self::Id(t) => {
                w.u16(0x0003);
                t.encode(w);
            }
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        match r.u16()? {
            0x0001 => Ok(Self::Current),
            0x0002 => Ok(Self::Null),
            0x0003 => Ok(Self::Id(VersionToken::decode(r)?)),
            _ => Err(DomainError::MalformedEncoding),
        }
    }
}

/// Exact object identity (SEAM-02 §3.1): the bucket scope and the exact key. Also the writer-lock identity, which
/// may name a key that does not exist yet (MVP §7 L562).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjectIdentity {
    /// Tenant, namespace and bucket.
    pub bucket: crate::scope::BucketScope,
    /// The exact key.
    pub key: crate::name::ObjectKey,
}

/// The binding tuple for pinned reads, placement hints and capabilities (SEAM-02 §3.1; MVP §6 L494): an exact object
/// and one immutable internal generation. Constructible only behind `mint-ids`, by nv-stx-kernel (OD-DM-17): when it
/// mints a `ResolvedVersion` after the ownership check, or creates a write candidate with a fresh generation.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjectVersionIdentity {
    object: ObjectIdentity,
    generation: InternalGenerationId,
}

impl ObjectVersionIdentity {
    /// The kernel's constructor (OD-DM-17).
    // SEAM-02 INV-DM-32: only the kernel mints identities; the token is the seal (0.27)
    #[cfg(feature = "mint-ids")]
    pub fn new(
        _seal: &crate::MintToken,
        object: ObjectIdentity,
        generation: InternalGenerationId,
    ) -> Self {
        Self { object, generation }
    }

    /// The exact object.
    pub fn object(&self) -> &ObjectIdentity {
        &self.object
    }

    /// The internal generation.
    pub fn generation(&self) -> InternalGenerationId {
        self.generation
    }

    /// Appends the DM-CBE encoding: `BucketScope` (48), the key as `ObjectKey`, then the generation (16); no struct
    /// header (SEAM-02 §3.16; 0.22).
    ///
    /// **Encode only.** There is no decoder: bytes never become an identity (INV-DM-32). A decoder of the same bytes
    /// yields an [`ObjectIdentity`] and an [`InternalGenerationId`], which a holder compares and never converts.
    ///
    /// ```compile_fail
    /// // CT-DM-35: ObjectVersionIdentity is not `Cbe`, so no `decode`/`from_cbe_slice` exists for it
    /// fn needs_cbe<T: nv_stx_types::Cbe>() {}
    /// needs_cbe::<nv_stx_types::version::ObjectVersionIdentity>();
    /// ```
    pub fn encode_cbe(&self, w: &mut Writer) {
        self.object.encode(w);
        self.generation.encode(w);
    }
}

impl Cbe for ObjectIdentity {
    /// `BucketScope` (48) then the key as `ObjectKey`; no struct header (SEAM-02 §3.16; 0.22). Plain data: an
    /// `ObjectIdentity` names an object and authorizes nothing, so decoding it mints nothing.
    fn encode(&self, w: &mut Writer) {
        self.bucket.encode(w);
        self.key.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            bucket: crate::scope::BucketScope::decode(r)?,
            key: crate::name::ObjectKey::decode(r)?,
        })
    }
}

/// A version after resolution (SEAM-02 §3.4): SEAM-03 returns an unminted `VersionRecordView`, and nv-stx-kernel,
/// the only crate allowed to call this constructor (OD-DM-17), builds this after the ownership check. In-flight reads
/// never switch generation halfway (MVP §6 L494): a response binds to this one value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedVersion {
    identity: ObjectVersionIdentity,
    seq: VersionSeq,
    public: PublicVersionId,
    kind: VersionKind,
    manifest: Option<crate::id::ManifestId>,
    logical_length: Option<crate::handle::LogicalLength>,
}

impl ResolvedVersion {
    /// The kernel's constructor (OD-DM-17). A delete marker has no manifest and no length, and an object version has
    /// both.
    ///
    /// # Errors
    /// `MalformedEncoding` when the manifest and length do not match the kind.
    // SEAM-02 INV-DM-32: only the kernel mints a resolved version; the token is the seal (0.27)
    #[cfg(feature = "mint-ids")]
    pub fn new(
        _seal: &crate::MintToken,
        identity: ObjectVersionIdentity,
        seq: VersionSeq,
        public: PublicVersionId,
        kind: VersionKind,
        manifest: Option<crate::id::ManifestId>,
        logical_length: Option<crate::handle::LogicalLength>,
    ) -> Result<Self, DomainError> {
        let consistent = match kind {
            VersionKind::DeleteMarker => manifest.is_none() && logical_length.is_none(),
            VersionKind::Object => manifest.is_some() && logical_length.is_some(),
        };
        if !consistent {
            return Err(DomainError::MalformedEncoding);
        }
        Ok(Self {
            identity,
            seq,
            public,
            kind,
            manifest,
            logical_length,
        })
    }

    /// What capabilities, pins and hints bind to.
    pub fn identity(&self) -> &ObjectVersionIdentity {
        &self.identity
    }
    /// The publication sequence.
    pub fn seq(&self) -> VersionSeq {
        self.seq
    }
    /// The public `versionId` alias; never a cache or pin key.
    pub fn public(&self) -> &PublicVersionId {
        &self.public
    }
    /// Object or delete marker.
    pub fn kind(&self) -> VersionKind {
        self.kind
    }
    /// The manifest; `None` for a delete marker.
    pub fn manifest(&self) -> Option<crate::id::ManifestId> {
        self.manifest
    }
    /// The logical length; `None` for a delete marker.
    pub fn logical_length(&self) -> Option<crate::handle::LogicalLength> {
        self.logical_length
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn version_seq_is_non_zero_ordered_and_checked() {
        assert!(VersionSeq::new(0).is_none());
        assert_eq!(VersionSeq::FIRST.get(), 1);
        assert_eq!(VersionSeq::FIRST.next().unwrap().get(), 2);
        assert!(VersionSeq::new(u64::MAX).unwrap().next().is_none());
        assert!(VersionSeq::new(2).unwrap() > VersionSeq::FIRST);
        let v = VersionSeq::new(0x0102_0304_0506_0708).unwrap();
        assert_eq!(v.to_cbe_vec(), [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(VersionSeq::from_cbe_slice(&v.to_cbe_vec()).unwrap(), v);
        assert_eq!(
            VersionSeq::from_cbe_slice(&[0; 8]),
            Err(DomainError::MalformedEncoding)
        );
    }
}
