//! Action identifiers (SEAM-02 §3.13c, 0.9): the text type of a SEAM-14 §3.9 `ActionId`.
//!
//! SEAM-14 owns the meaning, the planes and the `actions.v1.json` registry; DM hosts the text type so that
//! `nv-stx-metadata` (SEAM-03 `CredentialAnswer.restriction`) can name it without a same-layer edge to `nv-stx-auth`,
//! which re-exports it as `nv_stx_auth::action::ActionId`. This type checks the grammar only, never registry
//! membership.

use core::fmt;
use core::str::FromStr;

use crate::canon::{Cbe, Reader, Writer};
use crate::error::DomainError;
use crate::name::NameKind;

/// The longest action identifier in bytes, plane and `:` included (SEAM-02 §3.13c).
pub const ACTION_ID_MAX: usize = 128;

/// The longest name part in bytes (SEAM-02 §3.13c).
const NAME_MAX: usize = 120;

/// The planes an action may name (SEAM-14 §3.9). `node` and `recovery` are retired and refused.
const PLANES: [&str; 5] = ["s3", "nvstx", "mgmt", "console", "dev"];

/// A SEAM-14 action identifier, `<plane>:<name>`, checked against the SEAM-02 §3.13c grammar on every construction.
/// The bytes are the identity: nothing is normalised, case-folded or trimmed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ActionId(Box<str>);

impl ActionId {
    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The plane part (`s3`, `nvstx`, `mgmt`, `console` or `dev`).
    pub fn plane(&self) -> &str {
        self.0.split_once(':').map_or("", |(p, _)| p)
    }

    /// The name part after the plane.
    pub fn name(&self) -> &str {
        self.0.split_once(':').map_or("", |(_, n)| n)
    }
}

fn refused() -> DomainError {
    DomainError::InvalidName {
        kind: NameKind::ActionId,
    }
}

// SEAM-02 INV-DM-42: the one validation every constructor and decoder goes through
fn check(s: &str) -> Result<(), DomainError> {
    if s.len() > ACTION_ID_MAX {
        return Err(refused());
    }
    let (plane, name) = s.split_once(':').ok_or_else(refused)?;
    // SEAM-14 INV-AUZ-61: only the five live planes (§3.9); the retired `node` and `recovery` planes are refused
    // like any other
    if !PLANES.contains(&plane) {
        return Err(refused());
    }
    let name_ok = !name.is_empty()
        && name.len() <= NAME_MAX
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains("..");
    if name_ok { Ok(()) } else { Err(refused()) }
}

impl FromStr for ActionId {
    type Err = DomainError;

    /// # Errors
    /// `InvalidName { kind: ActionId }` for any text outside the SEAM-02 §3.13c grammar.
    fn from_str(s: &str) -> Result<Self, DomainError> {
        check(s)?;
        Ok(Self(s.into()))
    }
}

impl fmt::Display for ActionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Cbe for ActionId {
    /// A 2-byte big-endian length then the bytes (SEAM-02 §3.16, 0.9).
    fn encode(&self, w: &mut Writer) {
        // At most 128 bytes by construction, so the length always fits; a failure is impossible.
        let _ = w.bytes16(self.0.as_bytes());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        let bytes = r.bytes16()?;
        // a length above the bound is refused before the bytes are interpreted
        if bytes.len() > ACTION_ID_MAX {
            return Err(refused());
        }
        core::str::from_utf8(bytes).map_err(|_| refused())?.parse()
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for ActionId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for ActionId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = ActionId;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an action identifier `<plane>:<name>` (SEAM-02 §3.13c)")
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
                s.parse().map_err(E::custom)
            }
        }
        d.deserialize_str(V)
    }
}
