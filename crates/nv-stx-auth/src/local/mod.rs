//! `LocalAccountAuthenticator` (SEAM-14 §3.4): local-user password verification for the node realm (host journal)
//! and an operational product realm (CP-019 records administered by CP-023), with zero plugins (INV-AUZ-02).
//!
//! WP-D0-05 slice S3a (SEAM-14 0.11):
//! - the Argon2id password policy in [`password`];
//! - [`LoginName`] (§3.3 grammar) and [`SecretBytes`] (zeroized, never printed);
//! - the [`LocalCredentialStore`] trait, implemented by the services;
//! - [`LocalAccountAuthenticator::verify`].
//!
//! The broker's `LoginTransaction` and `AuthenticationResult` (§3.5, §3.6), the login-attempt throttle (§3.5.1) and
//! sessions (§3.7) come in later slices. The throttle is checked by the broker before a hash permit is taken.

pub mod password;

use core::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, PrincipalId, RealmId};
use nv_stx_types::principal::AuthorityScope;
use zeroize::Zeroizing;

use crate::AuthError;
pub use password::{PasswordPolicy, PhcString, PolicyError, Verified};

/// Concurrent hash computations per host (SEAM-14 §3.4).
pub const HASH_PERMITS: usize = 2;
/// New-password length bounds in bytes, UTF-8 (SEAM-14 §3.4).
pub const PASSWORD_LEN: core::ops::RangeInclusive<usize> = 15..=256;

/// A login name (SEAM-14 §3.3): 1-64 bytes of `[a-z0-9._-]`, starting with a letter or digit. Unique within its realm
/// only.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LoginName(String);

impl LoginName {
    /// Parses a login name; anything outside the §3.3 grammar is refused (no case folding, no trimming).
    ///
    /// # Errors
    /// [`AuthError::InvalidInput`].
    pub fn new(s: &str) -> Result<Self, AuthError> {
        let b = s.as_bytes();
        let ok = (1..=64).contains(&b.len())
            && b[0].is_ascii_alphanumeric()
            && b.iter().all(|&c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
            });
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(AuthError::InvalidInput)
        }
    }
    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for LoginName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LoginName({})", self.0)
    }
}

/// A submitted or new password. The bytes are zeroized on drop and never printed (INV-AUZ-42).
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// A secret as submitted at login. No length rule applies here: a wrong length simply never matches, and the
    /// work is the same as for any other failed login.
    pub fn submitted(bytes: &[u8]) -> Self {
        Self(Zeroizing::new(bytes.to_vec()))
    }
    /// A new password being set: 15-256 bytes of UTF-8 (SEAM-14 §3.4).
    ///
    /// # Errors
    /// [`AuthError::InvalidInput`] outside the length bounds or for invalid UTF-8.
    pub fn new_password(bytes: &[u8]) -> Result<Self, AuthError> {
        if !PASSWORD_LEN.contains(&bytes.len()) || core::str::from_utf8(bytes).is_err() {
            return Err(AuthError::InvalidInput);
        }
        Ok(Self::submitted(bytes))
    }
    pub(crate) fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: secrets never appear in logs, traces or diagnostics.
        f.write_str("SecretBytes(<redacted>)")
    }
}

/// The state of a local credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialState {
    /// Usable.
    Active,
    /// Administratively disabled.
    Disabled,
    /// Revoked; never usable again.
    Revoked,
}

/// One local password credential (SEAM-14 §3.4). The policy in force is read from the verifier's own PHC parameters.
#[derive(Debug, Clone)]
pub struct LocalCredentialRecord {
    /// The credential (kind `LocalPassword`).
    pub credential_id: CredentialId,
    /// The principal it authenticates.
    pub principal_id: PrincipalId,
    /// The realm it belongs to.
    pub realm: RealmId,
    /// The Argon2id verifier.
    pub verifier: PhcString,
    /// Bumped by every password set or reset.
    pub generation: CredentialGeneration,
    /// The holder must change the password before other operations.
    pub must_change: bool,
    /// Active, disabled or revoked.
    pub state: CredentialState,
}

/// Why a credential store failed. Never mapped to a login answer other than `AUZ_DEPENDENCY_UNAVAILABLE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreError {
    /// The store is unavailable (host journal read-only, CP-019 unreachable).
    Unavailable,
}

/// Where local credentials live (SEAM-14 §3.4): the node realm's host journal, or CP-019 through the scoped broker for
/// a product realm. Never both (INV-AUZ-04).
pub trait LocalCredentialStore: Send + Sync {
    /// The authority whose accounts this store holds.
    fn store_scope(&self) -> AuthorityScope;
    /// The credential of `login` in `realm`, if any.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`].
    fn lookup(
        &self,
        realm: RealmId,
        login: &LoginName,
    ) -> Result<Option<LocalCredentialRecord>, StoreError>;
    /// Records a successful verification, with a new verifier when the stored one was below the current policy.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`].
    fn record_verified(
        &self,
        credential: CredentialId,
        rehash: Option<PhcString>,
    ) -> Result<(), StoreError>;
}

/// A successful local verification: the inputs the broker needs to finish a login (§3.5 checks 5-7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalVerified {
    /// The authenticated principal.
    pub principal_id: PrincipalId,
    /// The credential that verified.
    pub credential_id: CredentialId,
    /// Its generation.
    pub generation: CredentialGeneration,
    /// The holder must change the password.
    pub must_change: bool,
}

/// Hash-computation counters, for telemetry and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HashStats {
    /// Argon2id computations started, real or dummy.
    pub computed: u64,
    /// The most computations ever in flight at once (never above [`HASH_PERMITS`]).
    pub peak_in_flight: u64,
}

struct Permits {
    in_flight: Mutex<usize>,
    freed: Condvar,
}

struct PermitGuard<'a>(&'a Permits);

impl Drop for PermitGuard<'_> {
    fn drop(&mut self) {
        let mut n = self
            .0
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *n -= 1;
        self.0.freed.notify_one();
    }
}

impl Permits {
    fn acquire(&self, peak: &AtomicU64) -> PermitGuard<'_> {
        let mut n = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *n >= HASH_PERMITS {
            n = self
                .freed
                .wait(n)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *n += 1;
        peak.fetch_max(*n as u64, Ordering::Relaxed);
        PermitGuard(self)
    }
}

/// Verifies local passwords against one store, fixed at construction (INV-AUZ-04).
pub struct LocalAccountAuthenticator<S: LocalCredentialStore> {
    store: S,
    policy: PasswordPolicy,
    dummy: PhcString,
    permits: Permits,
    computed: AtomicU64,
    peak: AtomicU64,
}

impl<S: LocalCredentialStore> fmt::Debug for LocalAccountAuthenticator<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalAccountAuthenticator")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl<S: LocalCredentialStore> LocalAccountAuthenticator<S> {
    /// An authenticator over `store` under `policy`. A dummy verifier is computed once, under the same policy, so an
    /// unknown login costs what a known one does (SEAM-14 §3.4 "Unknown login name").
    ///
    /// # Errors
    /// [`PolicyError::Hash`] if the dummy verifier cannot be computed.
    pub fn new(store: S, policy: PasswordPolicy) -> Result<Self, PolicyError> {
        let mut random = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut random[..])
            .map_err(|_| PolicyError::Hash)?;
        let dummy = policy.hash(&SecretBytes::submitted(&random[..]))?;
        Ok(Self {
            store,
            policy,
            dummy,
            permits: Permits {
                in_flight: Mutex::new(0),
                freed: Condvar::new(),
            },
            computed: AtomicU64::new(0),
            peak: AtomicU64::new(0),
        })
    }

    /// The store.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Hash-computation counters.
    pub fn hash_stats(&self) -> HashStats {
        HashStats {
            computed: self.computed.load(Ordering::Relaxed),
            peak_in_flight: self.peak.load(Ordering::Relaxed),
        }
    }

    /// One Argon2id computation, whatever `stored` holds. A malformed or out-of-bounds verifier computes nothing, so
    /// the dummy is computed in its place and the work stays constant (nv-stx7's review A1 of #457).
    fn check(&self, stored: &PhcString, secret: &SecretBytes) -> Verified {
        self.computed.fetch_add(1, Ordering::Relaxed);
        let verdict = self.policy.verify(stored, secret);
        if verdict == Verified::Malformed {
            // SEAM-14 INV-AUZ-41: same work as any other failed login.
            let _ = self.policy.verify(&self.dummy, secret);
        }
        verdict
    }

    /// Verifies `secret` for `login` in `realm` (SEAM-14 §3.4). It holds one of the [`HASH_PERMITS`] hash permits for
    /// the whole check; the broker checks the login-attempt throttle first (§3.5.1).
    ///
    /// Every failure is the same `AUZ_LOGIN_FAILED` after the same work:
    /// - an unknown login is verified against the dummy;
    /// - a disabled, revoked or other-realm credential is verified against its own verifier, then refused.
    ///
    /// No answer reveals that an account exists (INV-AUZ-41).
    ///
    /// A malformed or out-of-bounds stored verifier costs one dummy computation. After a match, a failure to rehash or
    /// to record the verification is still `AUZ_LOGIN_FAILED`.
    ///
    /// The wait for a permit has no deadline of its own: the broker calls this only within the SEAM-12 `PreAuthGate`
    /// budget (`ADM_PREAUTH_BUDGET`, SEAM-21), which bounds both the queue and its wait (§3.4, §3.5.1 "Hash permits").
    ///
    /// # Errors
    /// [`AuthError::LoginFailed`]; [`AuthError::DependencyUnavailable`] when the credential lookup itself fails (before
    /// any secret is checked, so it confirms nothing).
    pub fn verify(
        &self,
        realm: RealmId,
        login: &LoginName,
        secret: &SecretBytes,
    ) -> Result<LocalVerified, AuthError> {
        let _permit = self.permits.acquire(&self.peak);
        let record = self
            .store
            .lookup(realm, login)
            .map_err(|_| AuthError::DependencyUnavailable)?;
        let Some(rec) = record else {
            // SEAM-14 INV-AUZ-41: an unknown login costs one Argon2id computation, like a known one.
            let _ = self.check(&self.dummy, secret);
            return Err(AuthError::LoginFailed);
        };
        let verdict = self.check(&rec.verifier, secret);
        let Verified::Match { needs_rehash } = verdict else {
            return Err(AuthError::LoginFailed);
        };
        // SEAM-14 INV-AUZ-04: a credential of another realm never verifies here, even if a store returned it.
        if rec.state != CredentialState::Active || rec.realm != realm {
            return Err(AuthError::LoginFailed);
        }
        // SEAM-14 INV-AUZ-41: after a match, a failure is still `AUZ_LOGIN_FAILED`, never a distinct answer that
        // would confirm a guessed password to a caller who can make the store fail (nv-stx7's review A2 of #457).
        let rehash = if needs_rehash {
            Some(
                self.policy
                    .hash(secret)
                    .map_err(|_| AuthError::LoginFailed)?,
            )
        } else {
            None
        };
        self.store
            .record_verified(rec.credential_id, rehash)
            .map_err(|_| AuthError::LoginFailed)?;
        Ok(LocalVerified {
            principal_id: rec.principal_id,
            credential_id: rec.credential_id,
            generation: rec.generation,
            must_change: rec.must_change,
        })
    }
}
