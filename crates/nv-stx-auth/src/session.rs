//! Node-scope sessions (SEAM-14 §3.7; WP-D0-05 slice S3c): issue, verify at use, refresh with rotation and reuse
//! detection, revoke, and the §3.7 bounds.
//!
//! Scope: the sessions of one [`SessionOwner`].
//! - A node's built-in host ([`Sessions::new`]): audience `NodeMgmt(<this node>)` and `Recovery(<this node>)`. Their
//!   lifetimes run on the host's monotonic clock and are bound to the host `boot_id`, so node login works on a card
//!   whose wall clock is wrong after a reboot (SEAM-14 §3.7 time rules, OD-AUZ-05 default): a session of another boot
//!   is refused, since no trusted time is established on the card.
//! - A console ([`Sessions::for_console`], WP-D0-10 slice 1): audience `ConsoleMgmt(<this console>)` only, never
//!   restricted. Interim: §3.7 states no console lifetimes or time rule, so a console's sessions use the node table
//!   ([`NodeLifetimes`]) on the console process's monotonic clock, and its `boot_id` is the serving process's own, so
//!   a console restart ends every session (fail closed; no trusted time is read).
//!
//! Each owner issues and verifies only its own audiences: a node refuses `ConsoleMgmt` and a console refuses
//! `NodeMgmt` and `Recovery`, at issue and at every use (SEAM-23's node/console authority split). Cluster sessions need
//! SEAM-06 `TrustedClock` and are not issued here.
//!
//! Tokens are opaque (crate::token, OD-AUZ-14 default (b), open). Every operation runs as one critical section over
//! the store, and every write is a compare-and-set on the record's `rev`, so a write never resurrects a record that a
//! concurrent `revoke` changed. A store failure refuses with `AUZ_DEPENDENCY_UNAVAILABLE`, never an allow.

use core::fmt;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{
    ConsoleId, CredentialId, GroupId, NodeId, PrincipalId, ProviderInstanceId, RealmId,
};
use nv_stx_types::principal::AuthorityScope;

use crate::AuthError;
use crate::local::StoreError;
use crate::realm::Audience;
use crate::token::{self, IssuedToken, TokenHash, TokenKind};

/// Sessions per principal (SEAM-14 §3.7); the oldest is evicted, with an audit event.
pub const MAX_SESSIONS_PER_PRINCIPAL: usize = 32;
/// Sessions in a node's table (SEAM-14 §3.7).
pub const MAX_NODE_SESSIONS: usize = 4_096;
/// Prior refresh hashes kept per session to detect reuse of a rotated refresh token (SEAM-14 §3.7 refresh row and
/// node-session-table row: 8 × 32 B per record, so 4,096 records are ≈ 2.25 MiB before any store index).
pub const PRIOR_REFRESH: usize = 8;

/// Compare-and-set attempts to write a refresh-reuse revocation before the refusal reports the store unavailable.
const REUSE_REVOKE_ATTEMPTS: usize = 4;

const MINUTE_MS: u64 = 60_000;
const HOUR_MS: u64 = 60 * MINUTE_MS;

/// Node-maintenance session lifetimes (SEAM-14 §3.7 lifetime table), in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeLifetimes {
    access_ms: u64,
    idle_ms: u64,
    absolute_ms: u64,
}

impl NodeLifetimes {
    /// The §3.7 defaults: access 15 min, idle 30 min, absolute 8 h.
    pub const DEFAULT: Self = Self {
        access_ms: 15 * MINUTE_MS,
        idle_ms: 30 * MINUTE_MS,
        absolute_ms: 8 * HOUR_MS,
    };

    /// Lifetimes within the §3.7 bounds: access 5-60 min, idle at most absolute, absolute at most 12 h.
    ///
    /// # Errors
    /// [`AuthError::InvalidInput`] outside the bounds.
    pub const fn new(access_ms: u64, idle_ms: u64, absolute_ms: u64) -> Result<Self, AuthError> {
        if access_ms < 5 * MINUTE_MS
            || access_ms > 60 * MINUTE_MS
            || idle_ms == 0
            || idle_ms > absolute_ms
            || absolute_ms > 12 * HOUR_MS
        {
            return Err(AuthError::InvalidInput);
        }
        Ok(Self {
            access_ms,
            idle_ms,
            absolute_ms,
        })
    }

    /// The access-token lifetime.
    pub const fn access_ms(&self) -> u64 {
        self.access_ms
    }

    /// The absolute session lifetime.
    pub const fn absolute_ms(&self) -> u64 {
        self.absolute_ms
    }
}

/// A recovery session lives 10 minutes and never refreshes (SEAM-14 §3.7; SEAM-17 §3.10.2).
pub const RECOVERY_MS: u64 = 10 * MINUTE_MS;

/// Assurance of a session (SEAM-14 §3.6): `aal` 1..=3 and the factor set as the broker supplies it, whose bits are
/// SEAM-14 §3.6's append-only `FactorSet` registry. This library carries the bits and interprets none of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assurance {
    aal: u8,
    factors: u16,
}

impl Assurance {
    /// An assurance level 1..=3 with its factor bits.
    ///
    /// # Errors
    /// [`AuthError::InvalidInput`] for an `aal` outside 1..=3.
    pub const fn new(aal: u8, factors: u16) -> Result<Self, AuthError> {
        if aal < 1 || aal > 3 {
            return Err(AuthError::InvalidInput);
        }
        Ok(Self { aal, factors })
    }

    /// The assurance level.
    pub const fn aal(&self) -> u8 {
        self.aal
    }

    /// The factor bits.
    pub const fn factors(&self) -> u16 {
        self.factors
    }
}

/// Why a session was revoked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevokeReason {
    /// The holder logged out.
    Logout,
    /// An administrator revoked it.
    Administrative,
    /// A rotated refresh token was presented again (SEAM-14 §3.7).
    RefreshReuse,
}

/// Why a live session was evicted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvictReason {
    /// The principal's 33rd session evicted its oldest (SEAM-14 §3.7).
    PerPrincipalLimit,
    /// The node table was full after expired and revoked sessions were swept; the least recently used live session
    /// was evicted (this library's overflow rule; SEAM-14 §3.7 states only the bound).
    TableFull,
}

/// A session's state (SEAM-14 §3.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    /// Usable.
    Active,
    /// Revoked; never usable again.
    Revoked {
        /// Why.
        reason: RevokeReason,
    },
    /// Expired.
    Expired,
}

/// A restriction on a `NodeMgmt` session (SEAM-14 §3.7 `restriction`), never a new audience. Set at issue, kept by
/// every refresh and never widened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Restriction {
    /// Unrestricted.
    #[default]
    None,
    /// The claim consume's restricted host-maintenance session (SEAM-14 §3.19; SEAM-17 §3.10.5
    /// `restricted_host_maintenance`). Its action set is OD-AUZ-35's, enforced by the `NodeAdminEvaluator`.
    HostMaintenance,
}

/// An audited session outcome, for the broker to emit as a SEAM-14 §3.21 `mgt.session.*` event. It never carries a
/// token or a hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionEvent {
    /// A session was issued (`mgt.session.created`).
    Created {
        /// The session.
        session_id: CredentialId,
        /// Its principal.
        principal_id: PrincipalId,
    },
    /// Its tokens were rotated (`mgt.session.refreshed`).
    Refreshed {
        /// The session.
        session_id: CredentialId,
        /// Its principal.
        principal_id: PrincipalId,
    },
    /// It was revoked (`mgt.session.revoked`).
    Revoked {
        /// The session.
        session_id: CredentialId,
        /// Its principal.
        principal_id: PrincipalId,
        /// Why.
        reason: RevokeReason,
    },
    /// A live session was evicted by a bound (`mgt.session.revoked`, with the reason).
    Evicted {
        /// The session.
        session_id: CredentialId,
        /// Its principal.
        principal_id: PrincipalId,
        /// Which bound.
        reason: EvictReason,
    },
    /// A rotated refresh token was presented again; the session is revoked (`mgt.session.refresh_reuse_detected`).
    RefreshReuse {
        /// The session.
        session_id: CredentialId,
        /// Its principal.
        principal_id: PrincipalId,
    },
    /// Its idle or absolute deadline passed, or it is of another boot; it is now `Expired` (`mgt.session.expired`).
    Expired {
        /// The session.
        session_id: CredentialId,
        /// Its principal.
        principal_id: PrincipalId,
    },
}

/// The principal's current standing, read at every use and refresh (ADMIN §3.1 L118).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrincipalStanding {
    /// The principal's credential generation, bumped on reset, revocation and (SEAM-14 0.15 §3.7, from WP-D0-05 S4) a
    /// credential disable, so that a session minted before any of them is refused at its next use.
    pub credential_generation: CredentialGeneration,
    /// The principal's role/policy generation (bumped on a privilege change).
    pub policy_generation: u64,
}

/// A session record (SEAM-14 §3.7 fields). In node scope the `*_ms` times are host-monotonic milliseconds of the
/// boot `boot_id`, never wall-clock time.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionRecord {
    /// The session.
    pub session_id: CredentialId,
    /// Its principal.
    pub principal_id: PrincipalId,
    /// The issuing authority.
    pub authority: AuthorityScope,
    /// The one audience of the session and its tokens.
    pub audience: Audience,
    /// The realm the principal authenticated in.
    pub realm: RealmId,
    /// The authentication provider and its generation; `None` for a local login (no SEAM-02 provider generation type
    /// exists yet, so the generation is a plain number).
    pub provider: Option<(ProviderInstanceId, u64)>,
    /// The assurance reached.
    pub assurance: Assurance,
    /// When the principal authenticated.
    pub auth_time_ms: u64,
    /// Groups mapped by claim rules, with their expiry; empty for the local realm (no claim rules).
    pub mapped_groups: Vec<(GroupId, u64)>,
    /// The principal's credential generation at issue.
    pub session_generation: CredentialGeneration,
    /// The principal's role/policy generation at issue.
    pub policy_generation: u64,
    /// SHA-256 of the current access token.
    pub access_hash: TokenHash,
    /// When the current access token expires.
    pub access_expires_at_ms: u64,
    /// SHA-256 of the current refresh token; `None` for a recovery session.
    pub refresh_hash: Option<TokenHash>,
    /// Rotations so far.
    pub refresh_seq: u32,
    /// The last [`PRIOR_REFRESH`] rotated refresh hashes, newest last.
    pub prior_refresh: Vec<TokenHash>,
    /// Idle deadline.
    pub idle_expires_at_ms: u64,
    /// Absolute deadline.
    pub absolute_expires_at_ms: u64,
    /// Last successful use (least-recently-used eviction).
    pub last_used_ms: u64,
    /// The host boot this session belongs to.
    pub boot_id: [u8; 16],
    /// Record revision, bumped by every write (the store's compare-and-set key).
    pub rev: u64,
    /// State.
    pub state: SessionState,
    /// The session's restriction, fixed at issue (§3.7).
    pub restriction: Restriction,
}

impl fmt::Debug for SessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: no token hash in a log
        f.debug_struct("SessionRecord")
            .field("session_id", &self.session_id)
            .field("principal_id", &self.principal_id)
            .field("audience", &self.audience)
            .field("state", &self.state)
            .field("rev", &self.rev)
            .finish_non_exhaustive()
    }
}

impl SessionRecord {
    fn expired_at(&self, now: u64, boot_id: &[u8; 16]) -> bool {
        &self.boot_id != boot_id
            || now >= self.idle_expires_at_ms
            || now >= self.absolute_expires_at_ms
    }
}

/// Where a node's sessions live: the host journal in the service (WP-D0-05 S4), or [`MemSessionStore`]. Every method
/// may fail; a failure refuses the operation (`AUZ_DEPENDENCY_UNAVAILABLE`).
pub trait SessionStore: Send {
    /// Stores a new record.
    ///
    /// # Errors
    /// [`StoreError`] if the store cannot write.
    fn insert(&mut self, rec: SessionRecord) -> Result<(), StoreError>;
    /// The record whose current access hash is `h`.
    ///
    /// # Errors
    /// [`StoreError`] if the store cannot read.
    fn by_access(&self, h: &TokenHash) -> Result<Option<SessionRecord>, StoreError>;
    /// The record whose current or prior refresh hash is `h`.
    ///
    /// # Errors
    /// [`StoreError`] if the store cannot read.
    fn by_refresh(&self, h: &TokenHash) -> Result<Option<SessionRecord>, StoreError>;
    /// The record of `id`.
    ///
    /// # Errors
    /// [`StoreError`] if the store cannot read.
    fn get(&self, id: CredentialId) -> Result<Option<SessionRecord>, StoreError>;
    /// Replaces the record with `rec` if the stored one still has revision `expected_rev`; `Ok(false)` otherwise.
    ///
    /// # Errors
    /// [`StoreError`] if the store cannot write.
    fn put(&mut self, rec: SessionRecord, expected_rev: u64) -> Result<bool, StoreError>;
    /// Removes the record of `id`.
    ///
    /// # Errors
    /// [`StoreError`] if the store cannot write.
    fn remove(&mut self, id: CredentialId) -> Result<(), StoreError>;
    /// Every record of `principal`.
    ///
    /// # Errors
    /// [`StoreError`] if the store cannot read.
    fn sessions_of(&self, principal: PrincipalId) -> Result<Vec<SessionRecord>, StoreError>;
    /// Every record (read only when the table is full).
    ///
    /// # Errors
    /// [`StoreError`] if the store cannot read.
    fn all(&self) -> Result<Vec<SessionRecord>, StoreError>;
    /// How many records the store holds.
    ///
    /// # Errors
    /// [`StoreError`] if the store cannot read.
    fn count(&self) -> Result<usize, StoreError>;
}

/// An in-memory [`SessionStore`] with hash indexes.
#[derive(Default)]
pub struct MemSessionStore {
    records: HashMap<CredentialId, SessionRecord>,
    access: HashMap<TokenHash, CredentialId>,
    refresh: HashMap<TokenHash, CredentialId>,
}

impl MemSessionStore {
    fn unindex(&mut self, rec: &SessionRecord) {
        self.access.remove(&rec.access_hash);
        for h in rec.refresh_hash.iter().chain(&rec.prior_refresh) {
            self.refresh.remove(h);
        }
    }

    fn index(&mut self, rec: &SessionRecord) {
        self.access.insert(rec.access_hash, rec.session_id);
        for h in rec.refresh_hash.iter().chain(&rec.prior_refresh) {
            self.refresh.insert(*h, rec.session_id);
        }
    }
}

impl fmt::Debug for MemSessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemSessionStore")
            .field("records", &self.records.len())
            .finish_non_exhaustive()
    }
}

impl SessionStore for MemSessionStore {
    fn insert(&mut self, rec: SessionRecord) -> Result<(), StoreError> {
        self.index(&rec);
        self.records.insert(rec.session_id, rec);
        Ok(())
    }
    fn by_access(&self, h: &TokenHash) -> Result<Option<SessionRecord>, StoreError> {
        Ok(self
            .access
            .get(h)
            .and_then(|id| self.records.get(id))
            .cloned())
    }
    fn by_refresh(&self, h: &TokenHash) -> Result<Option<SessionRecord>, StoreError> {
        Ok(self
            .refresh
            .get(h)
            .and_then(|id| self.records.get(id))
            .cloned())
    }
    fn get(&self, id: CredentialId) -> Result<Option<SessionRecord>, StoreError> {
        Ok(self.records.get(&id).cloned())
    }
    fn put(&mut self, rec: SessionRecord, expected_rev: u64) -> Result<bool, StoreError> {
        let Some(old) = self.records.get(&rec.session_id).cloned() else {
            return Ok(false);
        };
        if old.rev != expected_rev {
            return Ok(false);
        }
        self.unindex(&old);
        self.index(&rec);
        self.records.insert(rec.session_id, rec);
        Ok(true)
    }
    fn remove(&mut self, id: CredentialId) -> Result<(), StoreError> {
        if let Some(old) = self.records.remove(&id) {
            self.unindex(&old);
        }
        Ok(())
    }
    fn sessions_of(&self, principal: PrincipalId) -> Result<Vec<SessionRecord>, StoreError> {
        Ok(self
            .records
            .values()
            .filter(|r| r.principal_id == principal)
            .cloned()
            .collect())
    }
    fn all(&self) -> Result<Vec<SessionRecord>, StoreError> {
        Ok(self.records.values().cloned().collect())
    }
    fn count(&self) -> Result<usize, StoreError> {
        Ok(self.records.len())
    }
}

/// A newly issued session: the tokens, returned once, and the evictions to audit.
#[derive(Debug)]
pub struct IssuedSession {
    /// The session.
    pub session_id: CredentialId,
    /// The access token (`nvx1a_`), or the recovery token (`nvx1v_`).
    pub access: IssuedToken,
    /// The refresh token (`nvx1r_`); `None` for a recovery session.
    pub refresh: Option<IssuedToken>,
    /// `Created`, then any evictions.
    pub events: Vec<SessionEvent>,
}

/// What a verified access token stands for. Holds no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSession {
    /// The session.
    pub session_id: CredentialId,
    /// Its principal.
    pub principal_id: PrincipalId,
    /// Its audience.
    pub audience: Audience,
    /// Its assurance.
    pub assurance: Assurance,
    /// The principal's policy generation the session was checked against.
    pub policy_generation: u64,
    /// When the access token expires.
    pub access_expires_at_ms: u64,
    /// The session's restriction (§3.7), for the `NodeAdminEvaluator` and the `SessionView`.
    pub restriction: Restriction,
    /// When the principal authenticated (the session's start), on the same clock as the deadlines.
    pub auth_time_ms: u64,
    /// The session's absolute deadline.
    pub absolute_expires_at_ms: u64,
}

/// A refused refresh: the code, and the `RefreshReuse` audit event when this very call detected a reused refresh token
/// and revoked the session (emitted once, by the call that wrote the revocation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefreshRefused {
    /// The refusal.
    pub error: AuthError,
    /// The reuse event, if this call revoked the session for reuse.
    pub event: Option<SessionEvent>,
}

impl From<AuthError> for RefreshRefused {
    fn from(error: AuthError) -> Self {
        Self { error, event: None }
    }
}

impl From<RefreshRefused> for AuthError {
    fn from(r: RefreshRefused) -> Self {
        r.error
    }
}

/// Rotated tokens from a refresh.
#[derive(Debug)]
pub struct Refreshed {
    /// The new access token.
    pub access: IssuedToken,
    /// The new refresh token.
    pub refresh: IssuedToken,
    /// The session after the rotation.
    pub session: VerifiedSession,
    /// `Refreshed`.
    pub events: Vec<SessionEvent>,
}

/// The principal's standing as the caller reads it: `Ok(None)` for an absent or inactive principal. It runs while
/// the session store is locked, so it must read the principal directory only and never call back into [`Sessions`]
/// (that would deadlock).
pub type StandingFn<'a> = &'a dyn Fn(PrincipalId) -> Result<Option<PrincipalStanding>, StoreError>;

/// The authority whose sessions a [`Sessions`] issues and verifies (SEAM-14 §3.7 `authority`). Fixed at construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionOwner {
    /// A node's built-in host: `NodeMgmt(node)` and `Recovery(node)`.
    Node(NodeId),
    /// A console: `ConsoleMgmt(console)` only.
    Console(ConsoleId),
}

impl SessionOwner {
    /// The `authority` of every session this owner issues.
    pub const fn authority(self) -> AuthorityScope {
        match self {
            SessionOwner::Node(n) => AuthorityScope::Node(n),
            SessionOwner::Console(c) => AuthorityScope::Console(c),
        }
    }

    /// Whether `endpoint` is an audience this owner issues and verifies.
    pub fn serves(self, endpoint: &Audience) -> bool {
        match (self, endpoint) {
            (SessionOwner::Node(n), Audience::NodeMgmt(a) | Audience::Recovery(a)) => *a == n,
            (SessionOwner::Console(c), Audience::ConsoleMgmt(a)) => *a == c,
            _ => false,
        }
    }
}

/// One owner's sessions (SEAM-14 §3.7), bound to the owner and its boot.
pub struct Sessions<S: SessionStore> {
    store: Mutex<S>,
    owner: SessionOwner,
    boot_id: [u8; 16],
    lifetimes: NodeLifetimes,
}

impl<S: SessionStore> fmt::Debug for Sessions<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sessions")
            .field("owner", &self.owner)
            .field("lifetimes", &self.lifetimes)
            .finish_non_exhaustive()
    }
}

fn unavailable(_: StoreError) -> AuthError {
    AuthError::DependencyUnavailable
}

impl<S: SessionStore> Sessions<S> {
    /// Sessions of node `node` in the boot `boot_id`.
    pub fn new(store: S, node: NodeId, boot_id: [u8; 16], lifetimes: NodeLifetimes) -> Self {
        Self {
            store: Mutex::new(store),
            owner: SessionOwner::Node(node),
            boot_id,
            lifetimes,
        }
    }

    /// Sessions of console `console` (WP-D0-10 slice 1): `ConsoleMgmt(console)` only. `boot_id` identifies the serving
    /// process (see the module note), and `lifetimes` are the interim node values.
    pub fn for_console(
        store: S,
        console: ConsoleId,
        boot_id: [u8; 16],
        lifetimes: NodeLifetimes,
    ) -> Self {
        Self {
            store: Mutex::new(store),
            owner: SessionOwner::Console(console),
            boot_id,
            lifetimes,
        }
    }

    /// Whose sessions these are.
    pub const fn owner(&self) -> SessionOwner {
        self.owner
    }

    fn lock(&self) -> Result<MutexGuard<'_, S>, AuthError> {
        // a poisoned store refuses (fail closed): a panic mid-write may have left it inconsistent
        self.store
            .lock()
            .map_err(|_| AuthError::DependencyUnavailable)
    }

    /// Issues a session for `principal` with audience `audience`, which must be this node's `NodeMgmt` or `Recovery`
    /// (a node's sessions), or this console's `ConsoleMgmt` (a console's).
    /// `session_id` is minted by the caller (this crate mints no IDs) and must be new.
    ///
    /// # Errors
    /// [`AuthError::InvalidInput`] for another audience or a reused `session_id`; [`AuthError::DependencyUnavailable`]
    /// if the store or the random source fails. A store failure after an eviction leaves the evicted sessions removed
    /// without returning their `Evicted` events, so the caller audits a failed issue as "evictions possibly
    /// unreported" (the random source is drawn before any eviction, so it never causes this).
    #[allow(clippy::too_many_arguments)] // the §3.7 record's inputs; a builder would hide which are required
    pub fn issue(
        &self,
        session_id: CredentialId,
        principal_id: PrincipalId,
        realm: RealmId,
        audience: Audience,
        assurance: Assurance,
        standing: PrincipalStanding,
        now: u64,
    ) -> Result<IssuedSession, AuthError> {
        self.issue_restricted(
            session_id,
            principal_id,
            realm,
            audience,
            assurance,
            standing,
            now,
            Restriction::None,
        )
    }

    /// [`Sessions::issue`] with a §3.7 `restriction`. `HostMaintenance` is only for a `NodeMgmt` session (the claim
    /// consume's, SEAM-14 §3.19); asking it of a recovery or console session is refused.
    ///
    /// # Errors
    /// As [`Sessions::issue`], and [`AuthError::InvalidInput`] for a restricted recovery or console session.
    #[allow(clippy::too_many_arguments)] // the §3.7 record's inputs plus the restriction
    pub fn issue_restricted(
        &self,
        session_id: CredentialId,
        principal_id: PrincipalId,
        realm: RealmId,
        audience: Audience,
        assurance: Assurance,
        standing: PrincipalStanding,
        now: u64,
        restriction: Restriction,
    ) -> Result<IssuedSession, AuthError> {
        // SEAM-14 INV-AUZ-13 OD-AUZ-05: a node issues only its own node-maintenance and recovery sessions, timed on its
        // monotonic clock; never a cluster or console session
        // SEAM-14 INV-AUZ-49: a console issues only its own ConsoleMgmt sessions, never a node or recovery one
        let recovery = match (self.owner, audience) {
            (SessionOwner::Node(own), Audience::NodeMgmt(n)) if n == own => false,
            (SessionOwner::Node(own), Audience::Recovery(n))
                if n == own && restriction == Restriction::None =>
            {
                true
            }
            (SessionOwner::Console(own), Audience::ConsoleMgmt(c))
                if c == own && restriction == Restriction::None =>
            {
                false
            }
            _ => return Err(AuthError::InvalidInput),
        };
        // SEAM-14 INV-AUZ-42 OD-AUZ-14: opaque tokens, only their SHA-256 is stored. Drawn before any eviction, so a
        // failing random source refuses with nothing evicted and no audit event lost
        let (access, refresh, access_ms, idle_ms, absolute_ms) = if recovery {
            (
                token::issue(TokenKind::Recovery)?,
                None,
                RECOVERY_MS,
                RECOVERY_MS,
                RECOVERY_MS,
            )
        } else {
            let l = self.lifetimes;
            (
                token::issue(TokenKind::Access)?,
                Some(token::issue(TokenKind::Refresh)?),
                l.access_ms,
                l.idle_ms,
                l.absolute_ms,
            )
        };
        let mut store = self.lock()?;
        if store.get(session_id).map_err(unavailable)?.is_some() {
            return Err(AuthError::InvalidInput);
        }
        let mut events = Vec::new();
        // §3.7 bound: 32 active sessions per principal, the oldest evicted with audit. Only live sessions count: a
        // revoked, expired or previous-boot record is no active session (the table sweep below removes those), so
        // logouts and lapsed logins never push out a session that is still in use
        let mut mine: Vec<SessionRecord> = store
            .sessions_of(principal_id)
            .map_err(unavailable)?
            .into_iter()
            .filter(|r| r.state == SessionState::Active && !r.expired_at(now, &self.boot_id))
            .collect();
        if mine.len() >= MAX_SESSIONS_PER_PRINCIPAL {
            mine.sort_by_key(|r| (r.auth_time_ms, r.rev));
            for old in mine
                .iter()
                .take(mine.len() + 1 - MAX_SESSIONS_PER_PRINCIPAL)
            {
                store.remove(old.session_id).map_err(unavailable)?;
                events.push(SessionEvent::Evicted {
                    session_id: old.session_id,
                    principal_id: old.principal_id,
                    reason: EvictReason::PerPrincipalLimit,
                });
            }
        }
        // §3.7 bound: 4,096 node sessions; sweep the unusable first, then evict the least recently used
        if store.count().map_err(unavailable)? >= MAX_NODE_SESSIONS {
            let all = store.all().map_err(unavailable)?;
            for r in all
                .iter()
                .filter(|r| r.state != SessionState::Active || r.expired_at(now, &self.boot_id))
            {
                store.remove(r.session_id).map_err(unavailable)?;
            }
            if store.count().map_err(unavailable)? >= MAX_NODE_SESSIONS {
                let mut live = store.all().map_err(unavailable)?;
                live.sort_by_key(|r| (r.last_used_ms, r.rev));
                // saturating: a store whose `all` and `count` disagree never panics here with the lock held
                let excess = (live.len() + 1).saturating_sub(MAX_NODE_SESSIONS);
                for old in live.iter().take(excess) {
                    store.remove(old.session_id).map_err(unavailable)?;
                    events.push(SessionEvent::Evicted {
                        session_id: old.session_id,
                        principal_id: old.principal_id,
                        reason: EvictReason::TableFull,
                    });
                }
            }
        }
        let absolute = now.saturating_add(absolute_ms);
        let rec = SessionRecord {
            session_id,
            principal_id,
            authority: self.owner.authority(),
            audience,
            realm,
            provider: None,
            assurance,
            auth_time_ms: now,
            mapped_groups: Vec::new(),
            session_generation: standing.credential_generation,
            policy_generation: standing.policy_generation,
            access_hash: access.hash(),
            access_expires_at_ms: now.saturating_add(access_ms).min(absolute),
            refresh_hash: refresh.as_ref().map(IssuedToken::hash),
            refresh_seq: 0,
            prior_refresh: Vec::new(),
            idle_expires_at_ms: now.saturating_add(idle_ms).min(absolute),
            absolute_expires_at_ms: absolute,
            last_used_ms: now,
            boot_id: self.boot_id,
            rev: 1,
            state: SessionState::Active,
            restriction,
        };
        store.insert(rec).map_err(unavailable)?;
        events.insert(
            0,
            SessionEvent::Created {
                session_id,
                principal_id,
            },
        );
        Ok(IssuedSession {
            session_id,
            access,
            refresh,
            events,
        })
    }

    /// The checks every use and refresh share, after the lookup: audience, boot, expiry, state, standing.
    fn check(
        &self,
        rec: &SessionRecord,
        endpoint: &Audience,
        now: u64,
        access: bool,
        current: StandingFn<'_>,
    ) -> Result<(), AuthError> {
        // SEAM-14 INV-AUZ-49: the token's audience is this endpoint's; checked before any state, so a token presented
        // at the wrong endpoint learns nothing about its session. The endpoint must also be one this owner serves, so a
        // record of another owner in a shared store never verifies here (the node and console authorities stay apart)
        if rec.audience != *endpoint || !self.owner.serves(endpoint) {
            return Err(AuthError::TokenInvalid);
        }
        // SEAM-14 INV-AUZ-13 OD-AUZ-05: monotonic deadlines of another boot mean nothing, and the card has no
        // trusted time, so a session of another boot is expired (checked before the deadlines)
        if rec.boot_id != self.boot_id {
            return Err(AuthError::TokenExpired);
        }
        if (access && now >= rec.access_expires_at_ms)
            || now >= rec.idle_expires_at_ms
            || now >= rec.absolute_expires_at_ms
        {
            return Err(AuthError::TokenExpired);
        }
        match rec.state {
            SessionState::Active => {}
            SessionState::Revoked { .. } => return Err(AuthError::SessionRevoked),
            SessionState::Expired => return Err(AuthError::TokenExpired),
        }
        // current account and role state at every use and refresh (SEAM-14 §3.7, ADMIN §3.1 L118)
        match current(rec.principal_id).map_err(unavailable)? {
            None => Err(AuthError::PrincipalInactive),
            Some(s)
                if s.credential_generation != rec.session_generation
                    || s.policy_generation != rec.policy_generation =>
            {
                Err(AuthError::SessionRevoked)
            }
            Some(_) => Ok(()),
        }
    }

    fn view(rec: &SessionRecord) -> VerifiedSession {
        VerifiedSession {
            session_id: rec.session_id,
            principal_id: rec.principal_id,
            audience: rec.audience,
            assurance: rec.assurance,
            policy_generation: rec.policy_generation,
            access_expires_at_ms: rec.access_expires_at_ms,
            restriction: rec.restriction,
            auth_time_ms: rec.auth_time_ms,
            absolute_expires_at_ms: rec.absolute_expires_at_ms,
        }
    }

    /// Verifies an access (or, at a `Recovery` endpoint, recovery) token presented at `endpoint` (SEAM-14 §3.7 token
    /// table), and extends the idle deadline (never past the absolute one).
    ///
    /// # Errors
    /// `AUZ_TOKEN_INVALID` for a malformed or unknown token or another audience; `AUZ_TOKEN_EXPIRED` for an expired
    /// token or session or another boot; `AUZ_SESSION_REVOKED` for a revoked session or changed principal
    /// generations; `AUZ_PRINCIPAL_INACTIVE`; `AUZ_DEPENDENCY_UNAVAILABLE` if the store or the standing read fails.
    pub fn verify_access(
        &self,
        presented: &str,
        endpoint: &Audience,
        current: StandingFn<'_>,
        now: u64,
    ) -> Result<VerifiedSession, AuthError> {
        let kind = match endpoint {
            Audience::Recovery(_) => TokenKind::Recovery,
            _ => TokenKind::Access,
        };
        let h = token::parse(kind, presented)?;
        let mut store = self.lock()?;
        let Some(rec) = store.by_access(&h).map_err(unavailable)? else {
            return Err(AuthError::TokenInvalid);
        };
        if !rec.access_hash.ct_eq(&h) {
            return Err(AuthError::TokenInvalid);
        }
        self.check(&rec, endpoint, now, true, current)?;
        let mut next = rec.clone();
        next.idle_expires_at_ms = now
            .saturating_add(if matches!(rec.audience, Audience::Recovery(_)) {
                RECOVERY_MS
            } else {
                self.lifetimes.idle_ms
            })
            .min(rec.absolute_expires_at_ms);
        next.last_used_ms = now;
        next.rev = rec.rev.saturating_add(1);
        // a write only over the record just checked (still Active at its revision)
        if !store.put(next.clone(), rec.rev).map_err(unavailable)? {
            // another writer of a shared store changed the record since the read: decide on its current state and
            // never overwrite it (a concurrent revoke stays revoked); the idle extension is skipped, the next use makes it
            let Some(now_rec) = store.get(rec.session_id).map_err(unavailable)? else {
                return Err(AuthError::SessionRevoked);
            };
            if !now_rec.access_hash.ct_eq(&h) {
                return Err(AuthError::TokenInvalid);
            }
            self.check(&now_rec, endpoint, now, true, current)?;
            return Ok(Self::view(&now_rec));
        }
        Ok(Self::view(&next))
    }

    /// Rotates a session's tokens with its refresh token (SEAM-14 §3.7): the session must pass every check of an access
    /// use except the access token's own expiry. A rotated refresh token presented again revokes the whole session.
    /// A client that retries one refresh concurrently presents an already rotated token and so loses its session.
    ///
    /// # Errors
    /// [`RefreshRefused`] with the codes of [`verify_access`](Self::verify_access). A reused refresh token is
    /// `AUZ_SESSION_REVOKED`, revokes the session and carries the one `RefreshReuse` event for audit; a later attempt on
    /// the revoked session carries none.
    pub fn refresh(
        &self,
        presented: &str,
        endpoint: &Audience,
        current: StandingFn<'_>,
        now: u64,
    ) -> Result<Refreshed, RefreshRefused> {
        // a recovery session never refreshes, and recovery endpoints take no refresh token
        if matches!(endpoint, Audience::Recovery(_)) {
            return Err(AuthError::TokenInvalid.into());
        }
        let h = token::parse(TokenKind::Refresh, presented)?;
        let mut store = self.lock()?;
        let Some(rec) = store.by_refresh(&h).map_err(unavailable)? else {
            return Err(AuthError::TokenInvalid.into());
        };
        self.check(&rec, endpoint, now, false, current)?;
        let current_match = rec.refresh_hash.is_some_and(|c| c.ct_eq(&h));
        if !current_match {
            // Refresh reuse (§3.7): a rotated refresh token came back: someone holds a copy; the session dies. A lost
            // compare-and-set (another writer on a shared store) re-reads and revokes again, so the revocation is
            // never dropped; if it cannot be written the refusal says so instead of claiming a revocation
            let mut cur = rec;
            for _ in 0..REUSE_REVOKE_ATTEMPTS {
                let mut next = cur.clone();
                next.state = SessionState::Revoked {
                    reason: RevokeReason::RefreshReuse,
                };
                next.rev = cur.rev.saturating_add(1);
                if store.put(next, cur.rev).map_err(unavailable)? {
                    // the one place the reuse is detected and the revocation written: its audit event leaves here
                    return Err(RefreshRefused {
                        error: AuthError::SessionRevoked,
                        event: Some(SessionEvent::RefreshReuse {
                            session_id: cur.session_id,
                            principal_id: cur.principal_id,
                        }),
                    });
                }
                match store.get(cur.session_id).map_err(unavailable)? {
                    Some(r) if r.state == SessionState::Active => cur = r,
                    // removed, or no longer active (revoked or expired by the other writer): dead either way
                    _ => return Err(AuthError::SessionRevoked.into()),
                }
            }
            return Err(AuthError::DependencyUnavailable.into());
        }
        let access = token::issue(TokenKind::Access)?;
        let refresh = token::issue(TokenKind::Refresh)?;
        let mut next = rec.clone();
        next.prior_refresh.push(h);
        if next.prior_refresh.len() > PRIOR_REFRESH {
            next.prior_refresh.remove(0);
        }
        next.refresh_hash = Some(refresh.hash());
        next.refresh_seq = rec.refresh_seq.saturating_add(1);
        // the previous access token stops verifying
        next.access_hash = access.hash();
        next.access_expires_at_ms = now
            .saturating_add(self.lifetimes.access_ms)
            .min(rec.absolute_expires_at_ms);
        next.idle_expires_at_ms = now
            .saturating_add(self.lifetimes.idle_ms)
            .min(rec.absolute_expires_at_ms);
        next.last_used_ms = now;
        next.rev = rec.rev.saturating_add(1);
        if !store.put(next.clone(), rec.rev).map_err(unavailable)? {
            // another writer changed the session between the read and the rotation (unreachable with one `Sessions`
            // per store); refused either way, with the true reason: revoked if it is now dead, otherwise retryable
            let alive = store
                .get(rec.session_id)
                .map_err(unavailable)?
                .is_some_and(|r| r.state == SessionState::Active);
            return Err(if alive {
                AuthError::DependencyUnavailable
            } else {
                AuthError::SessionRevoked
            }
            .into());
        }
        Ok(Refreshed {
            access,
            refresh,
            session: Self::view(&next),
            events: vec![SessionEvent::Refreshed {
                session_id: next.session_id,
                principal_id: next.principal_id,
            }],
        })
    }

    /// Revokes a session; `Ok(None)` if it is unknown or no longer active.
    ///
    /// # Errors
    /// [`AuthError::DependencyUnavailable`] if the store fails.
    pub fn revoke(
        &self,
        session_id: CredentialId,
        reason: RevokeReason,
    ) -> Result<Option<SessionEvent>, AuthError> {
        let mut store = self.lock()?;
        let Some(rec) = store.get(session_id).map_err(unavailable)? else {
            return Ok(None);
        };
        if rec.state != SessionState::Active {
            return Ok(None);
        }
        let mut next = rec.clone();
        next.state = SessionState::Revoked { reason };
        next.rev = rec.rev.saturating_add(1);
        if !store.put(next, rec.rev).map_err(unavailable)? {
            return Err(AuthError::DependencyUnavailable);
        }
        Ok(Some(SessionEvent::Revoked {
            session_id,
            principal_id: rec.principal_id,
            reason,
        }))
    }

    /// Revokes every active session of `principal` (a disable or credential reset) and returns one `Revoked` event per
    /// session it revoked; sessions already revoked or expired produce none.
    ///
    /// # Errors
    /// [`AuthError::DependencyUnavailable`] if the store fails. Sessions revoked before a failure stay revoked, but
    /// their events are not returned, so the caller audits a failed call as "revocation of `principal` incomplete" and
    /// retries it (a retry revokes the rest and reports those).
    pub fn revoke_principal(
        &self,
        principal: PrincipalId,
        reason: RevokeReason,
    ) -> Result<Vec<SessionEvent>, AuthError> {
        let mut store = self.lock()?;
        let mut events = Vec::new();
        for rec in store.sessions_of(principal).map_err(unavailable)? {
            if rec.state != SessionState::Active {
                continue;
            }
            let mut next = rec.clone();
            next.state = SessionState::Revoked { reason };
            next.rev = rec.rev.saturating_add(1);
            if !store.put(next, rec.rev).map_err(unavailable)? {
                return Err(AuthError::DependencyUnavailable);
            }
            events.push(SessionEvent::Revoked {
                session_id: rec.session_id,
                principal_id: rec.principal_id,
                reason,
            });
        }
        Ok(events)
    }

    /// Expires every active session whose idle or absolute deadline has passed at `now`, or that is of another boot
    /// (SEAM-18 `mgt.session.expired`, exactly once). Under the store lock, `record` gets one `Expired` event per due
    /// session first; only when it returns `true` (its records are durable) are those sessions marked `Expired`, so a
    /// session is never expired without its record and, the lock held throughout, never reported twice by this
    /// owner. A session whose access token alone lapsed is still live and not due. Returns how many it expired.
    ///
    /// # Errors
    /// [`AuthError::DependencyUnavailable`] if the store fails or `record` returns `false` (nothing is marked; the
    /// next call reports the same sessions again).
    pub fn expire_due(
        &self,
        now: u64,
        record: impl FnOnce(&[SessionEvent]) -> bool,
    ) -> Result<usize, AuthError> {
        let mut store = self.lock()?;
        let due: Vec<SessionRecord> = store
            .all()
            .map_err(unavailable)?
            .into_iter()
            // only this owner's records: another owner's in a shared store are never expired here
            .filter(|r| {
                r.authority == self.owner.authority()
                    && r.state == SessionState::Active
                    && r.expired_at(now, &self.boot_id)
            })
            .collect();
        if due.is_empty() {
            return Ok(0);
        }
        let events: Vec<SessionEvent> = due
            .iter()
            .map(|r| SessionEvent::Expired {
                session_id: r.session_id,
                principal_id: r.principal_id,
            })
            .collect();
        if !record(&events) {
            return Err(AuthError::DependencyUnavailable);
        }
        for rec in &due {
            let mut next = rec.clone();
            next.state = SessionState::Expired;
            next.rev = rec.rev.saturating_add(1);
            if !store.put(next, rec.rev).map_err(unavailable)? {
                return Err(AuthError::DependencyUnavailable);
            }
        }
        Ok(due.len())
    }

    /// How many sessions the store holds.
    ///
    /// # Errors
    /// [`AuthError::DependencyUnavailable`] if the store fails.
    pub fn count(&self) -> Result<usize, AuthError> {
        self.lock()?.count().map_err(unavailable)
    }
}
