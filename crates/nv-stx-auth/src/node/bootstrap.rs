//! The node activation claim and the first node administrator (SEAM-14 §3.19 "First node administrator"; SEAM-17
//! §3.10.3, §3.17.1; WP-D0-05 slice S3d).
//!
//! At first activation the host creates one `node_activation` claim (SEAM-17 §3.17.1 kind 4) whose secret is shown once
//! (the caller writes it to a root-only file). Consuming the claim creates the first node administrator, atomically,
//! and closes the claim for good:
//!
//! - **Two proofs** ([`ClaimProof`]): the local path (`node-root`, a uid-0 peer on `agent.mgmt.local`, which presents
//!   no secret) and the remote path (the claim secret over pinned management TLS). Both go through the same checks.
//! - **One answer for every refusal.** A consumed, unknown or other claim, a wrong or malformed secret, and a node realm
//!   that already has an administrator all answer [`AuthError::BootstrapClosed`] (`AUZ_BOOTSTRAP_CLOSED`, rendered
//!   `not_found`), so a refused consume reveals nothing about the claim's state.
//! - **Once, never reset.** A consumed claim is never reopened, renewed or re-created, and a store that lost its claim
//!   record must fail rather than answer "no claim" ([`BootstrapStore::claim`]): "consumed claims are never reset by
//!   provider removal or corrupt state" [ARCH] (ADMIN §1.1 L36).
//! - **No default password.** No account exists before the consume, and the first administrator's password is the
//!   operator's, checked against the new-password rule [ARCH] (ADMIN §1.1 L25).
//!
//! What is left to S4: the routes, the journal store (records `0x8023` and `0x8060`), the identity floors' consumed-claim
//! entry, the pre-auth budget (5 attempts per claim, 30 per source per hour, SEAM-17 §3.17.1), the
//! `restricted_host_maintenance` session issued after the consume, and emitting the returned [`BootstrapEvent`]s.

use core::fmt;
use std::sync::{Mutex, MutexGuard};

use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CredentialId, EnrollmentClaimId, PrincipalId, RealmId};

use crate::AuthError;
use crate::local::{
    CredentialState, LocalCredentialRecord, LoginName, PasswordPolicy, SecretBytes, StoreError,
    meets_new_password_rule,
};
use crate::token::{self, IssuedToken, TokenHash};

/// Whether the claim can still be consumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimState {
    /// Not consumed yet.
    Open,
    /// Consumed; never reopened.
    Consumed {
        /// The first node administrator the consume created.
        by: PrincipalId,
    },
}

/// The node activation claim as stored (SEAM-19 record `0x8023`, kind `node_activation`; the payload is S4's).
#[derive(Clone, PartialEq, Eq)]
pub struct ActivationClaim {
    /// The claim's ID (SEAM-02 `EnrollmentClaimId`, `nc_`), minted by the caller.
    pub claim_id: EnrollmentClaimId,
    /// The SHA-256 of the current secret's text; never the secret.
    pub secret_hash: TokenHash,
    /// 1 at creation, + 1 per renew.
    pub secret_generation: u64,
    /// Open or consumed.
    pub state: ClaimState,
    /// The record revision, for compare-and-set.
    pub rev: u64,
}

impl fmt::Debug for ActivationClaim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: the claim secret is stored as a hash and neither is printed
        f.debug_struct("ActivationClaim")
            .field("claim_id", &self.claim_id)
            .field("secret_generation", &self.secret_generation)
            .field("state", &self.state)
            .field("rev", &self.rev)
            .finish_non_exhaustive()
    }
}

/// A claim secret just issued: shown once to the caller (who writes it to a root-only file), never stored.
pub struct IssuedClaimSecret {
    claim_id: EnrollmentClaimId,
    secret: IssuedToken,
}

impl IssuedClaimSecret {
    /// The claim it belongs to.
    pub const fn claim_id(&self) -> EnrollmentClaimId {
        self.claim_id
    }

    /// The secret's text, 43 base64url characters (S3d finding F1: no seam fixes the form yet).
    pub fn text(&self) -> &str {
        self.secret.text()
    }

    /// The stored hash.
    pub const fn hash(&self) -> TokenHash {
        self.secret.hash()
    }
}

impl fmt::Debug for IssuedClaimSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: the secret is returned once and never printed
        f.debug_struct("IssuedClaimSecret")
            .field("claim_id", &self.claim_id)
            .finish_non_exhaustive()
    }
}

/// How the caller authenticated the consume or renew.
#[derive(Clone, Copy)]
pub enum ClaimProof<'a> {
    /// `node-root`: the caller verified a uid-0 `SO_PEERCRED` peer on `agent.mgmt.local` (SEAM-17 §3.10.4). This
    /// library cannot see the socket; only that caller may pass this proof.
    LocalRoot,
    /// The claim secret as presented on the remote consume path.
    Secret(&'a str),
}

impl fmt::Debug for ClaimProof<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: a presented secret is never printed
        f.write_str(match self {
            Self::LocalRoot => "LocalRoot",
            Self::Secret(_) => "Secret(<redacted>)",
        })
    }
}

/// The path a consume took, for the audit record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsumePath {
    /// `sudo nv-stxctl node claim` on `agent.mgmt.local`.
    Local,
    /// `POST /v1/system/enrollment-claims/{claim_id}/consume` with the claim secret.
    Remote,
}

/// The first node administrator, as the consume writes it: the account of the `node.admin` binding of the node realm
/// (the store persists the role with the account, SEAM-19 record `0x8060`).
#[derive(Clone, Debug)]
pub struct FirstAdmin {
    /// The login the operator chose.
    pub login: LoginName,
    /// The account's local password credential.
    pub record: LocalCredentialRecord,
}

/// What a successful operation reports for audit (IDs only, never a secret or hash). S4 emits it: `ClaimConsumed` is
/// SEAM-14 §3.21's `mgt.session.bootstrap_consumed` (a name requested from SEAM-18, not yet registered there);
/// `ClaimRenewed` has no §3.21 kind yet (requested, S3d finding F3).
/// A refused consume returns no event; S4's consume route audits refusals (reason class only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootstrapEvent {
    /// The claim was consumed and the first node administrator created.
    ClaimConsumed {
        /// The claim.
        claim_id: EnrollmentClaimId,
        /// The administrator created.
        principal_id: PrincipalId,
        /// Which path consumed it.
        path: ConsumePath,
    },
    /// The claim's secret was replaced (the old one no longer consumes).
    ClaimRenewed {
        /// The claim.
        claim_id: EnrollmentClaimId,
        /// The new secret's generation.
        secret_generation: u64,
    },
}

/// The outcome of [`BootstrapStore::commit_consume`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitOutcome {
    /// The consumed claim and the account were written together.
    Committed,
    /// The claim is no longer at the expected revision (consumed or renewed meanwhile); nothing was written.
    ClaimMoved,
    /// The node realm already has an administrator; nothing was written.
    AdminExists,
    /// An account with that login exists; nothing was written.
    LoginTaken,
}

/// Where the claim and the node realm's accounts live: the SEAM-19 §3.20 host journal (S4), or
/// [`MemBootstrapStore`]. Every `Err` is answered `AUZ_DEPENDENCY_UNAVAILABLE`.
pub trait BootstrapStore: Send {
    /// The activation claim.
    ///
    /// `Ok(None)` only when the store positively holds no claim record and never has (a fresh journal). A claim record
    /// that is missing after a consume, unreadable, truncated or fails its checksum is `Err`, never `Ok(None)`, so lost
    /// state can never reset the node to unclaimed [ARCH] (ADMIN §1.1 L36). The journal store also cross-checks the
    /// identity floors' consumed-claim entry before answering `None`.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`].
    fn claim(&self) -> Result<Option<ActivationClaim>, StoreError>;

    /// Whether the node realm has a `node.admin` account.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`].
    fn has_node_admin(&self) -> Result<bool, StoreError>;

    /// Writes `claim` if the stored claim is at `expected_rev`, or, with `None`, if no claim exists. Returns whether it
    /// was written.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`].
    fn put_claim(
        &mut self,
        claim: ActivationClaim,
        expected_rev: Option<u64>,
    ) -> Result<bool, StoreError>;

    /// In one atomic step (one journal batch, one `fdatasync`), writes the consumed claim and the first administrator's
    /// account, only if the stored claim is still open at `expected_rev`, the realm still has no administrator and no
    /// account has that login.
    ///
    /// # Errors
    /// [`StoreError::Unavailable`]; nothing was written.
    fn commit_consume(
        &mut self,
        consumed: ActivationClaim,
        expected_rev: u64,
        admin: FirstAdmin,
    ) -> Result<CommitOutcome, StoreError>;
}

/// An in-memory [`BootstrapStore`], for tests only. Never wire it into a running agent: it keeps nothing across a
/// restart, so a restarted node would answer `claim()` with `Ok(None)` and could be claimed again, which is the reset
/// the trait forbids (ADMIN §1.1 L36). S4's host-journal store is the production implementation.
#[derive(Debug, Default)]
pub struct MemBootstrapStore {
    claim: Option<ActivationClaim>,
    admins: Vec<FirstAdmin>,
}

impl MemBootstrapStore {
    /// An empty store: no claim, no account.
    pub fn new() -> Self {
        Self::default()
    }

    /// The node realm's accounts.
    pub fn accounts(&self) -> &[FirstAdmin] {
        &self.admins
    }
}

impl BootstrapStore for MemBootstrapStore {
    fn claim(&self) -> Result<Option<ActivationClaim>, StoreError> {
        Ok(self.claim.clone())
    }

    fn has_node_admin(&self) -> Result<bool, StoreError> {
        Ok(!self.admins.is_empty())
    }

    fn put_claim(
        &mut self,
        claim: ActivationClaim,
        expected_rev: Option<u64>,
    ) -> Result<bool, StoreError> {
        if self.claim.as_ref().map(|c| c.rev) != expected_rev {
            return Ok(false);
        }
        self.claim = Some(claim);
        Ok(true)
    }

    fn commit_consume(
        &mut self,
        consumed: ActivationClaim,
        expected_rev: u64,
        admin: FirstAdmin,
    ) -> Result<CommitOutcome, StoreError> {
        let open_at_rev = self.claim.as_ref().is_some_and(|c| {
            c.rev == expected_rev && c.state == ClaimState::Open && c.claim_id == consumed.claim_id
        });
        if !open_at_rev {
            return Ok(CommitOutcome::ClaimMoved);
        }
        if !self.admins.is_empty() {
            return Ok(CommitOutcome::AdminExists);
        }
        if self.admins.iter().any(|a| a.login == admin.login) {
            return Ok(CommitOutcome::LoginTaken);
        }
        self.claim = Some(consumed);
        self.admins.push(admin);
        Ok(CommitOutcome::Committed)
    }
}

/// Every store failure is a dependency failure, never a refusal that would look like a closed bootstrap.
const fn unavailable(_: StoreError) -> AuthError {
    AuthError::DependencyUnavailable
}

/// The node activation claim and the first node administrator over a [`BootstrapStore`]. Each operation's checks and
/// write run under one lock; the password hash is computed outside it, and the write is then a compare-and-set on the
/// revision the checks read.
pub struct Bootstrap<S: BootstrapStore> {
    store: Mutex<S>,
    realm: RealmId,
}

impl<S: BootstrapStore> fmt::Debug for Bootstrap<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bootstrap")
            .field("realm", &self.realm)
            .finish_non_exhaustive()
    }
}

impl<S: BootstrapStore> Bootstrap<S> {
    /// The claim of the node realm `realm` (the caller's ID: this crate mints no IDs).
    pub fn new(store: S, realm: RealmId) -> Self {
        Self {
            store: Mutex::new(store),
            realm,
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, S>, AuthError> {
        // a writer that panicked mid-update may have left the store half-written: refuse, never guess
        self.store
            .lock()
            .map_err(|_| AuthError::DependencyUnavailable)
    }

    /// Creates the activation claim at first activation and returns its secret, shown once.
    ///
    /// # Errors
    /// [`AuthError::InvalidInput`] if a claim exists (open or consumed) or the realm already has an administrator:
    /// never a second claim, never a reset; [`AuthError::DependencyUnavailable`] for a store or random-source failure.
    pub fn create(&self, claim_id: EnrollmentClaimId) -> Result<IssuedClaimSecret, AuthError> {
        let secret = token::issue_claim_secret()?;
        let mut store = self.lock()?;
        // Never reset (SEAM-17 §3.10.3; ADMIN §1.1 L36): a claim (open or consumed) or an administrator already in the
        // realm means this node was activated; a lost claim record is the store's Err, never "no claim"
        if store.claim().map_err(unavailable)?.is_some()
            || store.has_node_admin().map_err(unavailable)?
        {
            return Err(AuthError::InvalidInput);
        }
        let claim = ActivationClaim {
            claim_id,
            // SEAM-14 INV-AUZ-42: only the SHA-256 of the secret is stored
            secret_hash: secret.hash(),
            secret_generation: 1,
            state: ClaimState::Open,
            rev: 1,
        };
        if !store.put_claim(claim, None).map_err(unavailable)? {
            return Err(AuthError::InvalidInput);
        }
        Ok(IssuedClaimSecret { claim_id, secret })
    }

    /// The open claim `claim_id`, if `proof` holds for it and the realm has no administrator.
    fn open_claim(
        store: &S,
        claim_id: EnrollmentClaimId,
        presented: Option<&TokenHash>,
    ) -> Result<ActivationClaim, AuthError> {
        // SEAM-14 INV-AUZ-41: an unknown, other or consumed claim, a wrong secret and an existing administrator all get
        // the one AUZ_BOOTSTRAP_CLOSED, so a refused consume reveals nothing about the claim or the realm
        let claim = store
            .claim()
            .map_err(unavailable)?
            .filter(|c| c.claim_id == claim_id && c.state == ClaimState::Open)
            .ok_or(AuthError::BootstrapClosed)?;
        if let Some(h) = presented
            && !h.ct_eq(&claim.secret_hash)
        {
            return Err(AuthError::BootstrapClosed);
        }
        // The first administrator exists only while the node realm has none (§3.19 "First node administrator")
        if store.has_node_admin().map_err(unavailable)? {
            return Err(AuthError::BootstrapClosed);
        }
        Ok(claim)
    }

    /// Consumes the claim and creates the first node administrator `admin` with the operator's `password`, as
    /// `principal_id` with credential `credential_id` (the caller's IDs). Returns the account written and the audit
    /// event.
    ///
    /// # Errors
    /// - [`AuthError::InvalidInput`]: the password breaks the new-password rule (15-256 bytes of UTF-8, §3.4), checked
    ///   first, before anything is read; or the store reports the login taken.
    /// - [`AuthError::BootstrapClosed`]: the claim is consumed, unknown or another one, the secret is wrong or malformed,
    ///   the realm has an administrator, or a renew replaced the secret this consume proved. One answer for all.
    /// - [`AuthError::DependencyUnavailable`]: a store, lock or hash failure; nothing was written.
    #[allow(clippy::too_many_arguments)] // the operator's three inputs, the caller's two IDs, the proof and the policy
    pub fn consume(
        &self,
        claim_id: EnrollmentClaimId,
        proof: ClaimProof<'_>,
        admin: &LoginName,
        password: &SecretBytes,
        principal_id: PrincipalId,
        credential_id: CredentialId,
        policy: &PasswordPolicy,
    ) -> Result<(FirstAdmin, BootstrapEvent), AuthError> {
        // The new-password rule (§3.4) is checked here: SecretBytes does not record how it was made, and no default,
        // empty or short password may become the first administrator's (ADMIN §1.1 L25)
        if !meets_new_password_rule(password.expose()) {
            return Err(AuthError::InvalidInput);
        }
        let (presented, path) = match proof {
            ClaimProof::LocalRoot => (None, ConsumePath::Local),
            ClaimProof::Secret(text) => (
                // SEAM-14 INV-AUZ-41: a malformed secret gets the wrong secret's answer, so the parser is no oracle
                Some(token::parse_claim_secret(text).ok_or(AuthError::BootstrapClosed)?),
                ConsumePath::Remote,
            ),
        };
        // a renew between the checks and the write moves the claim: the local path (which proves no secret) tries once
        // more on the new revision; the remote path's secret is no longer current
        for attempt in 0..2 {
            let claim = Self::open_claim(&*self.lock()?, claim_id, presented.as_ref())?;
            // the next revision is checked before the hash: a claim at the last revision can never be written (a
            // saturated revision would let a compare-and-set succeed without advancing), and refusing spends no hash
            let next_rev = claim
                .rev
                .checked_add(1)
                .ok_or(AuthError::DependencyUnavailable)?;
            // the hash runs outside the lock and only after every check passed, so a refused attempt spends none
            let verifier = policy
                .hash(password)
                .map_err(|_| AuthError::DependencyUnavailable)?;
            let first = FirstAdmin {
                login: admin.clone(),
                record: LocalCredentialRecord {
                    credential_id,
                    principal_id,
                    realm: self.realm,
                    verifier,
                    generation: CredentialGeneration::FIRST,
                    must_change: false,
                    state: CredentialState::Active,
                },
            };
            let consumed = ActivationClaim {
                state: ClaimState::Consumed { by: principal_id },
                rev: next_rev,
                ..claim.clone()
            };
            let mut store = self.lock()?;
            match store
                .commit_consume(consumed, claim.rev, first.clone())
                .map_err(unavailable)?
            {
                CommitOutcome::Committed => {
                    let event = BootstrapEvent::ClaimConsumed {
                        claim_id,
                        principal_id,
                        path,
                    };
                    return Ok((first, event));
                }
                CommitOutcome::AdminExists => return Err(AuthError::BootstrapClosed),
                CommitOutcome::LoginTaken => return Err(AuthError::InvalidInput),
                CommitOutcome::ClaimMoved => {
                    let still_open = store
                        .claim()
                        .map_err(unavailable)?
                        .is_some_and(|c| c.claim_id == claim_id && c.state == ClaimState::Open);
                    if !(still_open && presented.is_none() && attempt == 0) {
                        return Err(AuthError::BootstrapClosed);
                    }
                }
            }
        }
        Err(AuthError::BootstrapClosed)
    }

    /// Replaces the claim's secret (the old one stops consuming) and returns the new one, shown once. Local only.
    ///
    /// # Errors
    /// [`AuthError::InvalidInput`] for a [`ClaimProof::Secret`] (renew is `node-root`'s, SEAM-17 §3.10.3);
    /// [`AuthError::BootstrapClosed`] if there is no open claim (a consumed claim is never renewed);
    /// [`AuthError::DependencyUnavailable`] for a store, lock or random-source failure.
    pub fn renew(
        &self,
        proof: ClaimProof<'_>,
    ) -> Result<(IssuedClaimSecret, BootstrapEvent), AuthError> {
        if !matches!(proof, ClaimProof::LocalRoot) {
            return Err(AuthError::InvalidInput);
        }
        let secret = token::issue_claim_secret()?;
        let mut store = self.lock()?;
        let claim = store
            .claim()
            .map_err(unavailable)?
            .filter(|c| c.state == ClaimState::Open)
            .ok_or(AuthError::BootstrapClosed)?;
        let renewed = ActivationClaim {
            // SEAM-14 INV-AUZ-42: only the SHA-256 of the new secret is stored
            secret_hash: secret.hash(),
            secret_generation: claim.secret_generation.saturating_add(1),
            rev: claim.rev.saturating_add(1),
            ..claim.clone()
        };
        let generation = renewed.secret_generation;
        if !store
            .put_claim(renewed, Some(claim.rev))
            .map_err(unavailable)?
        {
            // another writer of a shared store changed it: consumed means closed, anything else is retryable
            let consumed = store
                .claim()
                .map_err(unavailable)?
                .is_some_and(|c| c.state != ClaimState::Open);
            return Err(if consumed {
                AuthError::BootstrapClosed
            } else {
                AuthError::DependencyUnavailable
            });
        }
        let event = BootstrapEvent::ClaimRenewed {
            claim_id: claim.claim_id,
            secret_generation: generation,
        };
        Ok((
            IssuedClaimSecret {
                claim_id: claim.claim_id,
                secret,
            },
            event,
        ))
    }
}
