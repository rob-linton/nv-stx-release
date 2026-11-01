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
}

impl fmt::Display for NameKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProfileId => f.write_str("profile identifier"),
            Self::HardwareClass => f.write_str("hardware class"),
            Self::FolderPrefix => f.write_str("folder prefix"),
            Self::ActionId => f.write_str("action identifier"),
        }
    }
}

/// The longest folder prefix in bytes, the object-key limit (SEAM-02 §3.3; MVP §8 L580).
pub const MAX_FOLDER_PREFIX_BYTES: usize = 1024;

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
