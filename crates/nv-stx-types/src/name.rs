//! Name rules (SEAM-02 §3.3). Only the kinds the crate validates so far; the rest arrive with their types.

use core::fmt;

/// Which name rule a value failed (SEAM-02 §6 `InvalidName { kind }`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NameKind {
    /// A profile identifier: `[a-z0-9-]{1,63}` (SEAM-02 §3.12).
    ProfileId,
    /// A hardware class: `[a-z0-9][a-z0-9._-]{0,62}` (SEAM-02 §3.9, 0.4).
    HardwareClass,
}

impl fmt::Display for NameKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProfileId => f.write_str("profile identifier"),
            Self::HardwareClass => f.write_str("hardware class"),
        }
    }
}
