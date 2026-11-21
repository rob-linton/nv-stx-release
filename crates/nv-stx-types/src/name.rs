//! Name rules (SEAM-02 §3.3). Only the kinds the crate validates so far; the rest arrive with their types.

use core::fmt;

use crate::canon::{Cbe, Reader, Writer};
use crate::error::DomainError;

/// Which name rule a value failed (SEAM-02 §6 `InvalidName { kind }`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NameKind {
    /// A profile identifier: `[a-z0-9-]{1,63}` (SEAM-02 §3.12).
    ProfileId,
    /// A hardware class: `[a-z0-9][a-z0-9._-]{0,62}` (SEAM-02 §3.9, 0.4).
    HardwareClass,
    /// A folder prefix: 0-1,024 bytes of UTF-8 (SEAM-02 §3.3, 0.7).
    FolderPrefix,
    /// An action identifier `<plane>:<name>`, at most 128 bytes (SEAM-02 §3.13c, 0.9).
    ActionId,
    /// An object key that is empty (SEAM-02 §3.3, 0.16); an over-long key is `KeyTooLong`, invalid UTF-8 `InvalidUtf8`.
    ObjectKey,
    /// A bucket name outside the SEAM-02 §3.3 `BucketName` rule.
    BucketName,
    /// A capability identifier: `[a-z][a-z0-9.-]{0,62}` (SEAM-02 §3.12).
    CapabilityId,
    /// A tenant name outside the SEAM-02 §3.3 `TenantName` rule.
    TenantName,
    /// (S3.6 slice 1b) A namespace name outside the SEAM-02 §3.3 `NamespaceName` rule (the `TenantName` rule).
    NamespaceName,
}

impl fmt::Display for NameKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProfileId => f.write_str("profile identifier"),
            Self::HardwareClass => f.write_str("hardware class"),
            Self::FolderPrefix => f.write_str("folder prefix"),
            Self::ActionId => f.write_str("action identifier"),
            Self::ObjectKey => f.write_str("object key"),
            Self::BucketName => f.write_str("bucket name"),
            Self::CapabilityId => f.write_str("capability identifier"),
            Self::TenantName => f.write_str("tenant name"),
            Self::NamespaceName => f.write_str("namespace name"),
        }
    }
}

/// A tenant name (SEAM-02 §3.3 `TenantName`): 1-63 bytes, `[a-z0-9]` at both ends and `[a-z0-9-]` inside, no `--` at
/// positions 3-4 (refuses `xn--` punycode), not all digits. Lowercase only, so one name has one spelling: an
/// uppercase letter is refused, never folded, and the accepted bytes are the canonical form that TenantRecord `0x01`
/// field 5 and the TenantNameIndex `0x02` key store (P9 9b-3). Customer data: no `Display`, and a redacted `Debug`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TenantName(Box<str>);

impl TenantName {
    /// A tenant name, checked against the §3.3 rule. A pure function with no locale or Unicode tables, so every caller
    /// gets the same verdict.
    ///
    /// # Errors
    /// `InvalidName { kind: TenantName }`.
    pub fn parse(name: &str) -> Result<Self, DomainError> {
        if dns_label_rule(name) {
            Ok(Self(name.into()))
        } else {
            Err(DomainError::InvalidName {
                kind: NameKind::TenantName,
            })
        }
    }

    /// The canonical name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for TenantName {
    // SEAM-02 INV-DM-34: names are customer data; only the length is rendered
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TenantName(<{} bytes>)", self.0.len())
    }
}

/// The SEAM-02 §3.3 rule `TenantName` and `NamespaceName` share: 1-63 bytes, `[a-z0-9]` at both ends, `[a-z0-9-]`
/// inside, no `--` at positions 3-4, not all digits. Pure, no locale or Unicode tables.
fn dns_label_rule(name: &str) -> bool {
    let b = name.as_bytes();
    let alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=63).contains(&b.len())
        && b.iter().all(|c| alnum(c) || *c == b'-')
        && b.first().is_some_and(alnum)
        && b.last().is_some_and(alnum)
        && b.get(2..4) != Some(b"--".as_slice())
        && !b.iter().all(u8::is_ascii_digit)
}

/// (S3.6 slice 1b, EN-D2-07) A namespace name (SEAM-02 §3.3 `NamespaceName`): the [`TenantName`] rule, a DNS label of
/// the namespace endpoint (MVP §6 L446). Lowercase only, so one name has one spelling: an uppercase letter is refused,
/// never folded, and the accepted bytes are the canonical form the per-tenant NamespaceNameIndex key stores. Unique
/// per tenant, never across tenants. Customer data: no `Display`, and a redacted `Debug`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamespaceName(Box<str>);

impl NamespaceName {
    /// A namespace name, checked against the §3.3 rule (the same verdict for every caller).
    ///
    /// # Errors
    /// `InvalidName { kind: NamespaceName }`.
    pub fn parse(name: &str) -> Result<Self, DomainError> {
        if dns_label_rule(name) {
            Ok(Self(name.into()))
        } else {
            Err(DomainError::InvalidName {
                kind: NameKind::NamespaceName,
            })
        }
    }

    /// The canonical name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for NamespaceName {
    // SEAM-02 INV-DM-34: names are customer data; only the length is rendered
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NamespaceName(<{} bytes>)", self.0.len())
    }
}

/// An S3 bucket name (SEAM-02 §3.3): 3-63 bytes of `[a-z0-9.-]`, alphanumeric at both ends, no `..`, `.-` or `-.`,
/// and not formatted as an IPv4 address. Customer data: no `Display`, and a redacted `Debug`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BucketName(Box<str>);

impl BucketName {
    /// A bucket name, checked against the §3.3 rule.
    ///
    /// # Errors
    /// `InvalidName { kind: BucketName }`.
    pub fn new(name: &str) -> Result<Self, DomainError> {
        let b = name.as_bytes();
        let inner =
            |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'.' || *c == b'-';
        let edge = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
        let ipv4 = {
            let labels: Vec<&str> = name.split('.').collect();
            labels.len() == 4
                && labels
                    .iter()
                    .all(|l| !l.is_empty() && l.bytes().all(|c| c.is_ascii_digit()))
        };
        let ok = (3..=63).contains(&b.len())
            && b.iter().all(inner)
            && edge(b.first())
            && edge(b.last())
            && !name.contains("..")
            && !name.contains(".-")
            && !name.contains("-.")
            && !ipv4;
        if ok {
            Ok(Self(name.into()))
        } else {
            Err(DomainError::InvalidName {
                kind: NameKind::BucketName,
            })
        }
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for BucketName {
    // SEAM-02 INV-DM-34: names are customer data; only the length is rendered
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BucketName(<{} bytes>)", self.0.len())
    }
}

/// The longest folder prefix in bytes, the object-key limit (SEAM-02 §3.3; MVP §8 L580).
pub const MAX_FOLDER_PREFIX_BYTES: usize = 1024;

/// The exact S3 object key (SEAM-02 §3.3): 1-1,024 bytes of valid UTF-8, stored and compared as raw bytes with no
/// normalization, trimming, case folding, percent-decoding or slash collapsing. Ordering is unsigned byte order, the
/// order the metadata store lists in (MVP §6 L492).
///
/// Tenant data: no `Display`, no `From<&str>`/`From<String>`/`AsRef<Path>`, and a redacted `Debug` (MVP §16 L1089).
/// Cheap to clone (shared bytes), because one key travels through many stages of a request.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectKey(std::sync::Arc<[u8]>);

impl ObjectKey {
    /// The longest key in bytes (SEAM-02 INV-DM-05; MVP §8 L580).
    pub const MAX_BYTES: usize = 1024;

    /// A key from its exact wire bytes.
    ///
    /// # Errors
    /// `InvalidName { kind: ObjectKey }` for an empty key, `KeyTooLong` above 1,024 bytes (a precise error, never a
    /// truncation), and `InvalidUtf8` for bytes that are not UTF-8.
    // SEAM-02 INV-DM-05: 1-1,024 bytes, checked, never truncated
    pub fn from_wire_bytes(b: &[u8]) -> Result<Self, DomainError> {
        if b.is_empty() {
            return Err(DomainError::InvalidName {
                kind: NameKind::ObjectKey,
            });
        }
        if b.len() > Self::MAX_BYTES {
            return Err(DomainError::KeyTooLong);
        }
        if core::str::from_utf8(b).is_err() {
            return Err(DomainError::InvalidUtf8);
        }
        Ok(Self(b.into()))
    }

    /// The exact bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The key as text; infallible, because the constructor checked UTF-8.
    pub fn as_str(&self) -> &str {
        // validated at construction; the fallback is unreachable and never returns another key's text
        core::str::from_utf8(&self.0).unwrap_or_default()
    }

    /// Explicit, auditable exposure for namespace-private logs; SEAM-18 decides when this may be called.
    pub fn expose_for_namespace_log(&self) -> &str {
        self.as_str()
    }

    /// Length in bytes (1..=1024).
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always false: an object key has at least one byte. Present so `len` has its usual companion.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for ObjectKey {
    /// Redacted: the key never reaches a log through `Debug`; only its length shows (MVP §16 L1089).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObjectKey(<redacted len={}>)", self.0.len())
    }
}

/// A folder prefix (SEAM-02 §3.3): 0-1,024 bytes of valid UTF-8 under the object-key byte rules, stored and compared
/// as raw bytes with no normalization, trimming, case folding, percent-decoding or slash collapsing; the empty prefix
/// is the bucket root. A distinct type from an object key: `a` and `a/` are different values.
///
/// Like an object key it is tenant data: it has no `Display`, its `Debug` is redacted, and it is built only from
/// bytes through [`FolderPrefix::new`], never from `&str` by conversion.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FolderPrefix(Box<[u8]>);

impl FolderPrefix {
    /// The bucket root (the empty prefix).
    pub fn root() -> Self {
        Self(Box::default())
    }

    /// A prefix from its exact bytes.
    ///
    /// # Errors
    /// `InvalidName { kind: FolderPrefix }` for more than 1,024 bytes or invalid UTF-8.
    // SEAM-02 INV-DM-21: the limit is checked, never a truncation
    pub fn new(bytes: &[u8]) -> Result<Self, DomainError> {
        if bytes.len() > MAX_FOLDER_PREFIX_BYTES || core::str::from_utf8(bytes).is_err() {
            return Err(DomainError::InvalidName {
                kind: NameKind::FolderPrefix,
            });
        }
        Ok(Self(bytes.into()))
    }

    /// The exact bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether this is the bucket root.
    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for FolderPrefix {
    /// Redacted: tenant data never reaches a log through `Debug`; only the length shows.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FolderPrefix(<{} bytes>)", self.0.len())
    }
}

impl Cbe for ObjectKey {
    /// A 2-byte big-endian length then the exact bytes (SEAM-02 §3.16; 0.22).
    fn encode(&self, w: &mut Writer) {
        // At most 1,024 bytes by construction, so the length always fits; a failure is impossible.
        let _ = w.bytes16(&self.0);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        // SEAM-02 INV-DM-05: the decoded key passes the same 1-1,024-byte UTF-8 rule, byte-exact
        Self::from_wire_bytes(r.bytes16()?)
    }
}

impl Cbe for FolderPrefix {
    /// A 2-byte big-endian length then the bytes (SEAM-02 §3.16).
    fn encode(&self, w: &mut Writer) {
        // At most 1,024 bytes by construction, so the length always fits; a failure is impossible.
        let _ = w.bytes16(&self.0);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        // the decoded value passes the constructor's rules
        Self::new(r.bytes16()?)
    }
}
