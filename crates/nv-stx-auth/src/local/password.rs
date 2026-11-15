//! Password hashing for the `LocalAccountAuthenticator` (SEAM-14 §3.4; OD-AUZ-03 closed at (a): Argon2id from the
//! pinned `argon2` 0.6.0, SEAM-01 0.29 `[library]` and confined to this crate).
//!
//! Argon2id v1.3, a 16-byte random salt and a 32-byte output, stored as a PHC string. The policy is never set below
//! the floor (INV-AUZ-44): hashing is never weakened for footprint, benchmarks or development. A stored verifier whose
//! parameters are below the current policy still verifies, and is rehashed on that successful login.

use core::cell::Cell;
use core::fmt;

use argon2::password_hash::phc::PasswordHash;
use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use super::SecretBytes;

/// Salt length of a new verifier, in bytes (SEAM-14 §3.4).
pub const SALT_LEN: usize = 16;
/// Hash output length, in bytes (SEAM-14 §3.4).
pub const OUTPUT_LEN: usize = 32;

/// The PHC parameter names a stored verifier carries: exactly these, each once, in this order (SEAM-14 §3.4 step 2).
const PHC_PARAMS: [&str; 3] = ["m", "t", "p"];

thread_local! {
    /// Argon2id computations run on this thread, counted where they run (see [`argon2_computations_on_this_thread`]).
    static ARGON2_COMPUTATIONS: Cell<u64> = const { Cell::new(0) };
}

/// Counts one Argon2id computation on this thread. Called immediately before the argon2 crate computes, and nowhere
/// else, so the count is the work done, not what a caller reports.
fn count_argon2_computation() {
    ARGON2_COMPUTATIONS.with(|c| c.set(c.get().saturating_add(1)));
}

/// How many Argon2id computations [`PasswordPolicy::hash`] and [`PasswordPolicy::verify`] have run on the calling
/// thread since it started: the computation-site count, a test oracle independent of the authenticator's own
/// `HashStats` (nv-stx7's review MED-2 of #613). It is per thread, so it is not host telemetry; `HashStats` is.
///
/// It is incremented inside `hash` (a new verifier, a rehash, the authenticator's dummy) and inside `verify` on the
/// path that runs Argon2id (a match or a mismatch; never for a [`Verified::Malformed`] verifier, which is not
/// computed). It is per thread because both run synchronously on the caller's thread, and tests run in parallel on
/// their own threads: a caller reads it before and after an operation on the same thread and takes the difference.
pub fn argon2_computations_on_this_thread() -> u64 {
    ARGON2_COMPUTATIONS.with(Cell::get)
}

/// Argon2id cost parameters (SEAM-14 §3.4 "Parameters").
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PasswordPolicy {
    m_kib: u32,
    t: u32,
    p: u32,
}

impl fmt::Debug for PasswordPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "argon2id(m={},t={},p={})", self.m_kib, self.t, self.p)
    }
}

/// Why a policy could not be built or a verifier not produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyError {
    /// Below the floor (m = 19,456 KiB, t = 2) or p = 0 (INV-AUZ-44).
    BelowFloor,
    /// Above the ceiling (m = 262,144 KiB, t = 10, p = 4).
    AboveCeiling,
    /// The hash could not be computed (parameters the argon2 crate refuses, or the CSPRNG failed).
    Hash,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PolicyError::BelowFloor => {
                "password policy below the Argon2id floor (m 19456 KiB, t 2)"
            }
            PolicyError::AboveCeiling => {
                "password policy above the Argon2id ceiling (m 262144 KiB, t 10, p 4)"
            }
            PolicyError::Hash => "password hash failed",
        })
    }
}

impl std::error::Error for PolicyError {}

impl PasswordPolicy {
    /// The default: m = 65,536 KiB, t = 3, p = 1 (SEAM-14 §3.4).
    pub const DEFAULT: Self = Self {
        m_kib: 65_536,
        t: 3,
        p: 1,
    };
    /// The floor: m = 19,456 KiB, t = 2, p = 1. No policy is ever below it (INV-AUZ-44).
    pub const FLOOR: Self = Self {
        m_kib: 19_456,
        t: 2,
        p: 1,
    };

    /// The ceiling: m = 262,144 KiB (256 MiB), t = 10, p = 4. No policy is above it, and no stored verifier outside
    /// [`FLOOR`](Self::FLOOR)..=`CEILING` is ever computed, so a record cannot make a login allocate without bound while
    /// it holds one of the two hash permits (SEAM-14 §3.4, 0.11; nv-stx7's review F1 of #457).
    pub const CEILING: Self = Self {
        m_kib: 262_144,
        t: 10,
        p: 4,
    };

    /// A policy within the floor and the ceiling in every parameter.
    ///
    /// # Errors
    /// [`PolicyError::BelowFloor`] when m, t or p is below the floor; [`PolicyError::AboveCeiling`] above the ceiling.
    pub const fn new(m_kib: u32, t: u32, p: u32) -> Result<Self, PolicyError> {
        // SEAM-14 INV-AUZ-44: never below the floor, whatever the footprint target or build mode.
        if m_kib < Self::FLOOR.m_kib || t < Self::FLOOR.t || p < Self::FLOOR.p {
            return Err(PolicyError::BelowFloor);
        }
        if m_kib > Self::CEILING.m_kib || t > Self::CEILING.t || p > Self::CEILING.p {
            return Err(PolicyError::AboveCeiling);
        }
        Ok(Self { m_kib, t, p })
    }

    /// True when (m, t, p) lies within the floor and the ceiling.
    const fn in_bounds(m_kib: u32, t: u32, p: u32) -> bool {
        m_kib >= Self::FLOOR.m_kib
            && t >= Self::FLOOR.t
            && p >= Self::FLOOR.p
            && m_kib <= Self::CEILING.m_kib
            && t <= Self::CEILING.t
            && p <= Self::CEILING.p
    }

    /// Memory cost in KiB.
    pub const fn m_kib(&self) -> u32 {
        self.m_kib
    }
    /// Iterations.
    pub const fn t(&self) -> u32 {
        self.t
    }
    /// Lanes.
    pub const fn p(&self) -> u32 {
        self.p
    }

    fn hasher(&self) -> Result<Argon2<'static>, PolicyError> {
        let params = Params::new(self.m_kib, self.t, self.p, Some(OUTPUT_LEN))
            .map_err(|_| PolicyError::Hash)?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }

    /// A new verifier for `secret` under this policy, with a fresh 16-byte salt from the system CSPRNG.
    ///
    /// # Errors
    /// [`PolicyError::Hash`] if the CSPRNG or the hash fails.
    pub fn hash(&self, secret: &SecretBytes) -> Result<PhcString, PolicyError> {
        let mut salt = [0u8; SALT_LEN];
        SystemRandom::new()
            .fill(&mut salt)
            .map_err(|_| PolicyError::Hash)?;
        let hasher = self.hasher()?;
        count_argon2_computation();
        let phc = hasher
            .hash_password_with_salt(secret.expose(), &salt)
            .map_err(|_| PolicyError::Hash)?;
        Ok(PhcString(phc.to_string()))
    }

    /// Checks `secret` against `stored`. Only an Argon2id v1.3 verifier with a 16-byte salt, a 32-byte output and cost
    /// parameters within the floor and the ceiling is accepted; anything else is [`Verified::Malformed`], never a match
    /// (fail closed), and no hash is computed for it.
    pub fn verify(&self, stored: &PhcString, secret: &SecretBytes) -> Verified {
        let Some((hash, params)) = stored.policy_parts() else {
            return Verified::Malformed;
        };
        let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
        count_argon2_computation();
        match hasher.verify_password(secret.expose(), &hash) {
            Ok(()) => Verified::Match {
                needs_rehash: params.m_cost() < self.m_kib
                    || params.t_cost() < self.t
                    || params.p_cost() < self.p,
            },
            Err(_) => Verified::Mismatch,
        }
    }
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The outcome of [`PasswordPolicy::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verified {
    /// The secret matches; `needs_rehash` when the stored parameters are below the current policy.
    Match {
        /// Rehash under the current policy on this successful login (SEAM-14 §3.4).
        needs_rehash: bool,
    },
    /// The secret does not match.
    Mismatch,
    /// The stored verifier is not an Argon2id v1.3 PHC string with a 16-byte salt, a 32-byte output and parameters
    /// within the floor and the ceiling.
    Malformed,
}

/// A PHC verifier string (`$argon2id$v=19$m=…,t=…,p=…$<salt>$<hash>`). It is verification material, not a secret, but
/// it is never logged: `Debug` shows only the parameters part.
#[derive(Clone, PartialEq, Eq)]
pub struct PhcString(String);

impl PhcString {
    /// Wraps a stored PHC string; it is parsed and checked only by [`PasswordPolicy::verify`].
    pub fn from_stored(s: String) -> Self {
        Self(s)
    }
    /// The PHC text, for the credential store.
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// The parsed verifier and its parameters when it meets every SEAM-14 §3.4 verifier rule: an Argon2id v1.3
    /// (`v=19`) PHC string whose parameter list is exactly `m`, `t` and `p`, each within [`PasswordPolicy::FLOOR`]..=
    /// [`PasswordPolicy::CEILING`], with a [`SALT_LEN`]-byte salt and an [`OUTPUT_LEN`]-byte output. `None` otherwise.
    /// [`PasswordPolicy::verify`] and the host-journal codec both judge a stored verifier by this one function.
    ///
    /// "Exactly `m`, `t` and `p`" is checked on the parsed names before any value is read: three parameters, named
    /// `m`, `t`, `p` in that order (the PHC order of the Argon2 reference encoding, the form §3.4 and the CDDL write,
    /// and the only form [`PasswordPolicy::hash`] produces). A missing, repeated, reordered or extra name is refused.
    /// The check must come first: the pinned argon2 0.6.0 `Params::try_from` fills a missing `m`, `t` or `p` with its
    /// defaults and keeps the last of a repeated one, so a list without it would pass (nv-stx7's review MED-1 of #613).
    fn policy_parts(&self) -> Option<(PasswordHash, Params)> {
        let hash = PasswordHash::new(&self.0).ok()?;
        let mut names = hash.params.iter().map(|(name, _)| name);
        let exact_mtp = PHC_PARAMS
            .iter()
            .all(|want| names.next().is_some_and(|n| n.as_str() == *want))
            && names.next().is_none();
        if !exact_mtp {
            return None;
        }
        let params = Params::try_from(&hash).ok()?;
        let shape_ok = hash.algorithm == Algorithm::Argon2id.ident()
            && hash.version == Some(Version::V0x13.into())
            && hash.salt.as_ref().map(|s| s.len()) == Some(SALT_LEN)
            && hash.hash.as_ref().map(|h| h.len()) == Some(OUTPUT_LEN)
            && params.output_len() == Some(OUTPUT_LEN)
            && params.keyid().is_empty()
            && params.data().is_empty();
        // SEAM-14 INV-AUZ-44: a stored verifier below the floor never authenticates, and one above the ceiling is
        // never computed (unbounded memory while holding a hash permit).
        let bounds_ok =
            PasswordPolicy::in_bounds(params.m_cost(), params.t_cost(), params.p_cost());
        (shape_ok && bounds_ok).then_some((hash, params))
    }

    /// Whether the text meets every §3.4 verifier rule ([`PasswordPolicy::verify`]'s own check). The host-journal
    /// codec refuses a `0x8060` verifier that fails it as damaged, never as a stale form to rehash; (P9 root login)
    /// storage refuses a bootstrap statement's root verifier that fails it before its latch, so no stored root
    /// credential is one no login could ever match.
    pub fn is_policy_verifier(&self) -> bool {
        self.policy_parts().is_some()
    }
}

impl fmt::Debug for PhcString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // the algorithm, version and parameters fields only: never the salt or the hash
        let head: Vec<&str> = self.0.split('$').take(4).collect();
        write!(f, "PhcString({}$…)", head.join("$"))
    }
}

// SEAM-18 INV-TEL-07: a password verifier (salt and hash) has no telemetry form
impl nv_stx_telemetry::scope::NeverEmit for PhcString {}
