//! Profile identifiers (SEAM-02 §3.12): `[a-z0-9-]{1,63}` plus a `u16` version. DM owns the identifiers and the
//! admission rule; each consuming seam owns its profile's semantics. The registry and admission arrive later.

use core::fmt;
use core::str::FromStr;

use crate::canon::{Cbe, NAME_MAX, Reader, Writer};
use crate::error::DomainError;
use crate::name::NameKind;

/// A profile identifier such as `trusted-infrastructure` or `kms-custody-dedicated-dpu`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProfileId(String);

impl ProfileId {
    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn valid_profile_id(b: &[u8]) -> bool {
    (1..=NAME_MAX).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

impl FromStr for ProfileId {
    type Err = DomainError;

    /// `[a-z0-9-]{1,63}` only.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if valid_profile_id(s.as_bytes()) {
            Ok(Self(s.to_owned()))
        } else {
            Err(DomainError::InvalidName {
                kind: NameKind::ProfileId,
            })
        }
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProfileId({})", self.0)
    }
}

/// A registry entry: identifier and version (SEAM-02 §3.12).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProfileRef {
    /// The profile identifier.
    pub id: ProfileId,
    /// Its version.
    pub version: u16,
}

impl Cbe for ProfileRef {
    /// The identifier as a name type (1-byte length + bytes) then the version; no struct header (SEAM-02 §3.16).
    fn encode(&self, w: &mut Writer) {
        // A ProfileId is at most NAME_MAX bytes by construction, so name8 cannot fail here.
        if w.name8(self.id.0.as_bytes()).is_ok() {
            w.u16(self.version);
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        let b = r.name8()?;
        let id = core::str::from_utf8(b)
            .ok()
            .filter(|_| valid_profile_id(b))
            .map(|s| ProfileId(s.to_owned()))
            .ok_or(DomainError::InvalidName {
                kind: NameKind::ProfileId,
            })?;
        Ok(Self {
            id,
            version: r.u16()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_id_syntax() {
        for ok in [
            "trusted-infrastructure",
            "kms-custody-dedicated-dpu",
            "a",
            "0",
            &"a".repeat(63),
        ] {
            assert!(ok.parse::<ProfileId>().is_ok(), "{ok}");
        }
        for bad in ["", "Trusted", "a_b", "a b", "é", "a.b", &"a".repeat(64)] {
            assert_eq!(
                bad.parse::<ProfileId>(),
                Err(DomainError::InvalidName {
                    kind: NameKind::ProfileId
                }),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn ct_dm_22_profile_ref_cbe() {
        let p = ProfileRef {
            id: "hybrid-kms".parse().unwrap(),
            version: 1,
        };
        let b = p.to_cbe_vec();
        let mut want = vec![10u8];
        want.extend_from_slice(b"hybrid-kms");
        want.extend_from_slice(&[0, 1]);
        assert_eq!(b, want);
        assert_eq!(ProfileRef::from_cbe_slice(&b), Ok(p));
        let mut bad = b.clone();
        bad[1] = b'H';
        assert_eq!(
            ProfileRef::from_cbe_slice(&bad),
            Err(DomainError::InvalidName {
                kind: NameKind::ProfileId
            })
        );
        assert_eq!(
            ProfileRef::from_cbe_slice(&b[..b.len() - 1]),
            Err(DomainError::MalformedEncoding)
        );
    }
}
