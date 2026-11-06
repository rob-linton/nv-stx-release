//! Rating identity (SEAM-25 §3.16, §3.27): the engine version a rating run names, and the digest algorithm of its
//! canonical inputs and results. Identity only: the `rating-v1` engine is CP-023's (`billing/model/rating/`), never
//! in this crate, which every data-path binary links.

/// The rating engine a run used; part of the canonical inputs and so of the digest (§3.16.3). A behaviour change
/// (rounding, tier walk, proration) is a new version, and every version stays callable (§5, INV-BIL-34).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RatingEngineVersion(pub &'static str);

impl RatingEngineVersion {
    /// `rating-v1` (§3.16.2).
    pub const V1: RatingEngineVersion = RatingEngineVersion("rating-v1");

    /// Every engine version, oldest first; append-only.
    pub const ALL: &'static [RatingEngineVersion] = &[Self::V1];

    /// The version named `s`; `None` for any name not in [`Self::ALL`] (never a default engine).
    #[must_use]
    pub fn lookup(s: &str) -> Option<RatingEngineVersion> {
        Self::ALL.iter().copied().find(|v| v.0 == s)
    }

    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        self.0
    }
}

/// The digest algorithm of rating inputs, results and rate versions (§3.27): SHA-256, 32 bytes. CP-023 computes it
/// through the identity crypto facade; this crate holds no crypto.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DigestAlgorithm {
    Sha256 = 1,
}

impl DigestAlgorithm {
    /// The algorithm every v1 rating digest uses.
    pub const RATING_V1: DigestAlgorithm = DigestAlgorithm::Sha256;

    /// Digest length in bytes.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
        }
    }

    /// The algorithm's name as the seam writes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
        }
    }
}
