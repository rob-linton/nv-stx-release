//! The writer-lock record and its pure state transitions (SEAM-06 §3.6, §3.7, §3.11, §3.12).
//!
//! No I/O and no clock reads: the caller reads the record, the namespace fence and the counter floor inside one
//! quorum-backed transaction, calls a transition here and writes the result (with the SEAM-03 `0x18` index and the
//! `lock.changed` outbox event) in the same transaction. Times are passed in as [`UnixMillis`] and are informational
//! only; nothing here decides on them. Acquire, heartbeat and owner release (S4.6 slice 2), and orphaning by observation,
//! owner reconcile (reactivate) and administrative break of an orphaned lock (slice 3); transfer, resolve-and-release,
//! reconcile of a recovery-blocked lock and restore land with their work packages.
//!
//! The caller has already authorized the request (INV-LK-17), checked that the namespace is active and its epoch is the
//! one it pinned (§3.9 row 1), opened the presented token ([`crate::token::open`]) and matched it to the identity
//! ([`crate::token::applies_to`]).

use core::fmt;

use nv_stx_errors::ErrorCode;
use nv_stx_types::generation::{
    FencingCounter, LockPolicyGeneration, LockTokenKeyGeneration, NamespaceEpoch, WriterFenceRef,
};
use nv_stx_types::id::{InternalGenerationId, LockSessionId, PrincipalId};

use crate::identity::LockIdentity;
use crate::time::UnixMillis;
use crate::token::LockTokenPayload;

/// `format_version` of `schemas/records/lk/writer-lock.v1`.
pub const FORMAT_VERSION: u16 = 1;
/// The longest `client_session_label`, in bytes.
pub const CLIENT_SESSION_LABEL_MAX: usize = 128;
/// The most idempotency entries a record keeps.
pub const MAX_IDEMPOTENCY_ENTRIES: usize = 4;

/// A writer-lock refusal: one registered `LK_*` code (SEAM-06 §6.2), with no further detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LkRefusal {
    /// `LK_LOCK_HELD`: another session or principal holds the lock.
    LockHeld,
    /// `LK_LOCK_ORPHANED`: the lock is orphaned; only reconcile or break resolve it.
    LockOrphaned,
    /// `LK_LOCK_RECOVERY_BLOCKED`: a restored lock awaits reconciliation.
    LockRecoveryBlocked,
    /// `LK_FENCED`: the presented token does not name the current session and counter.
    Fenced,
    /// `LK_NAMESPACE_EPOCH_STALE`: the token or the lock is from another namespace epoch.
    NamespaceEpochStale,
    /// `LK_UNSUPPORTED_RECORD`: an unknown format, kind or state; treated as held.
    UnsupportedRecord,
}

impl LkRefusal {
    /// The registered code.
    pub const fn code(self) -> ErrorCode {
        use nv_stx_errors::lk;
        match self {
            Self::LockHeld => lk::LK_LOCK_HELD,
            Self::LockOrphaned => lk::LK_LOCK_ORPHANED,
            Self::LockRecoveryBlocked => lk::LK_LOCK_RECOVERY_BLOCKED,
            Self::Fenced => lk::LK_FENCED,
            Self::NamespaceEpochStale => lk::LK_NAMESPACE_EPOCH_STALE,
            Self::UnsupportedRecord => lk::LK_UNSUPPORTED_RECORD,
        }
    }
}

impl fmt::Display for LkRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.code(), f)
    }
}

impl std::error::Error for LkRefusal {}

/// `kind` (u8): `1` workflow, `2` operation; any other code is kept as `Unknown` and refused (INV-LK-47).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LockKind {
    /// 1: a persistent workflow lock with a token.
    Workflow,
    /// 2: a short operation lock serializing one publication attempt.
    Operation,
    /// A code this release does not know.
    Unknown(u8),
}

impl LockKind {
    /// The wire code.
    pub const fn code(self) -> u8 {
        match self {
            Self::Workflow => 1,
            Self::Operation => 2,
            Self::Unknown(c) => c,
        }
    }

    /// The kind of a wire code; unknown codes are kept, never defaulted.
    pub const fn from_code(c: u8) -> Self {
        match c {
            1 => Self::Workflow,
            2 => Self::Operation,
            other => Self::Unknown(other),
        }
    }
}

/// `state` (u8): `1` active, `2` orphaned, `3` recovery-blocked, `4` released (tombstone).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WriterLockState {
    /// 1: held by its owner session.
    Active,
    /// 2: the owner stopped heartbeating; only reconcile or break resolve it.
    Orphaned,
    /// 3: restored; awaits reconciliation.
    RecoveryBlocked,
    /// 4: released; the tombstone keeps the fencing counter.
    Released,
    /// A code this release does not know: treated as held (INV-LK-47).
    Unknown(u8),
}

impl WriterLockState {
    /// The wire code.
    pub const fn code(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Orphaned => 2,
            Self::RecoveryBlocked => 3,
            Self::Released => 4,
            Self::Unknown(c) => c,
        }
    }

    /// The state of a wire code; unknown codes are kept, never defaulted.
    pub const fn from_code(c: u8) -> Self {
        match c {
            1 => Self::Active,
            2 => Self::Orphaned,
            3 => Self::RecoveryBlocked,
            4 => Self::Released,
            other => Self::Unknown(other),
        }
    }
}

/// `client_session_label`: UTF-8, at most 128 bytes, display only and never authority.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ClientSessionLabel(String);

impl ClientSessionLabel {
    /// A label of at most [`CLIENT_SESSION_LABEL_MAX`] bytes, or `None`.
    pub fn new(s: &str) -> Option<Self> {
        (s.len() <= CLIENT_SESSION_LABEL_MAX).then(|| Self(s.to_owned()))
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ClientSessionLabel {
    /// The length only: the label is client-chosen text (MVP §16 L1089).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ClientSessionLabel(len={})", self.0.len())
    }
}

/// The lock action an idempotency entry records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LockAction {
    /// The acquire that created the current lock.
    Acquire,
    /// The owner reconcile that reactivated the current lock under a new session (slice 3).
    Reconcile,
}

/// One idempotency entry: the digest of the request's `Idempotency-Key` and the action it performed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IdempotencyEntry {
    /// The idempotency-key digest.
    pub key_digest: [u8; 32],
    /// The action.
    pub op: LockAction,
}

/// The logical writer-lock record (`schemas/records/lk/writer-lock.v1`, the §3.6 fields this slice uses). The value
/// codec is SEAM-03's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterLockRecord {
    /// [`FORMAT_VERSION`]; any other value is refused.
    pub format_version: u16,
    /// Workflow or operation lock.
    pub kind: LockKind,
    /// The lock state.
    pub state: WriterLockState,
    /// The authenticated owner principal.
    pub owner_principal: PrincipalId,
    /// The owner session; replaced on reactivate and transfer.
    pub owner_session: LockSessionId,
    /// Display only.
    pub client_session_label: Option<ClientSessionLabel>,
    /// Strictly increasing per identity, across tombstone GC.
    pub fencing_counter: FencingCounter,
    /// The namespace epoch at acquire or last reconcile.
    pub acquired_epoch: NamespaceEpoch,
    /// The head generation read in the acquire transaction; `None` when the key was absent.
    pub base_generation: Option<InternalGenerationId>,
    /// Updated by each publication under this counter.
    pub last_published_generation: Option<InternalGenerationId>,
    /// The effective lock-policy generation at acquire or reconcile.
    pub lock_policy_generation: LockPolicyGeneration,
    /// The ring key the current token was sealed under.
    pub token_key_generation: LockTokenKeyGeneration,
    /// +1 per accepted heartbeat.
    pub heartbeat_seq: u64,
    /// Bounded by policy.
    pub heartbeat_interval_ms: u32,
    /// Bounded by policy.
    pub orphan_after_ms: u32,
    /// Informational only.
    pub acquired_at: UnixMillis,
    /// Informational only.
    pub last_heartbeat_at: UnixMillis,
    /// Informational only.
    pub state_changed_at: UnixMillis,
    /// The last lock actions, for replay; at most [`MAX_IDEMPOTENCY_ENTRIES`].
    pub idempotency: Vec<IdempotencyEntry>,
    /// +1 on every write; the CAS token for management `If-Match` (OD-LK-03).
    pub record_revision: u64,
}

impl WriterLockRecord {
    /// The writer fence this record grants, as tokens, capabilities and `published_under` carry it.
    pub fn fence_ref(&self, identity: &LockIdentity) -> WriterFenceRef {
        WriterFenceRef {
            identity_digest: identity.digest(),
            fencing_counter: self.fencing_counter,
            session: self.owner_session,
            namespace_epoch: self.acquired_epoch,
        }
    }

    /// The token payload for this record's current owner, session and counter (the issuer seals it).
    pub fn token_payload(&self, identity: &LockIdentity, issued_at_ms: u64) -> LockTokenPayload {
        LockTokenPayload {
            workflow: self.kind == LockKind::Workflow,
            identity_digest: identity.digest(),
            namespace_epoch: self.acquired_epoch,
            fencing_counter: self.fencing_counter,
            lock_session_id: self.owner_session,
            owner_principal_id: self.owner_principal,
            issued_at_ms,
        }
    }
}

/// An acquire request, already authorized (`nvstx:AcquireWriterLock`) and with the effective policy not `off`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcquireRequest {
    /// The authenticated caller, the new owner.
    pub principal: PrincipalId,
    /// A fresh random session (the caller's CSPRNG; nothing here draws randomness).
    pub session: LockSessionId,
    /// Display only.
    pub client_session_label: Option<ClientSessionLabel>,
    /// The digest of the request's `Idempotency-Key`.
    pub idempotency_key_digest: [u8; 32],
    /// The namespace epoch read in this transaction.
    pub namespace_epoch: NamespaceEpoch,
    /// The effective lock-policy generation read in this transaction.
    pub lock_policy_generation: LockPolicyGeneration,
    /// The ring key the new token will be sealed under.
    pub token_key_generation: LockTokenKeyGeneration,
    /// The head generation read in this transaction; `None` when the key is absent.
    pub base_generation: Option<InternalGenerationId>,
    /// Bounded by policy.
    pub heartbeat_interval_ms: u32,
    /// Bounded by policy.
    pub orphan_after_ms: u32,
    /// Informational.
    pub now: UnixMillis,
}

/// The result of a transition: the record to write, or the unchanged record of a replay (`changed == false`, nothing
/// to write).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transition {
    /// The record after the transition.
    pub record: WriterLockRecord,
    /// `false` for an idempotent replay: the record is the stored one, unchanged.
    pub changed: bool,
}

/// Refuses a record this release cannot interpret: it is held, never free (fail closed).
fn check_format(rec: &WriterLockRecord) -> Result<(), LkRefusal> {
    // SEAM-06 INV-LK-47: an unknown format, kind or state is treated as held (LK_UNSUPPORTED_RECORD)
    if rec.format_version != FORMAT_VERSION
        || matches!(rec.kind, LockKind::Unknown(_))
        || matches!(rec.state, WriterLockState::Unknown(_))
    {
        return Err(LkRefusal::UnsupportedRecord);
    }
    Ok(())
}

fn next_revision(rev: u64) -> Result<u64, LkRefusal> {
    // a revision never wraps: an exhausted record cannot be advanced in this format
    rev.checked_add(1).ok_or(LkRefusal::UnsupportedRecord)
}

/// `acquire` (§3.7): none or released → active with counter `max(tombstone, floor) + 1` and a new session; an active
/// lock acquired again by its owner with the same idempotency key is a replay; anything else held is refused.
///
/// `floor` is the namespace `lock_counter_floor` (0 when never raised).
///
/// # Errors
/// `LK_LOCK_HELD` (active, by anyone else or with another idempotency key; also an active operation lock),
/// `LK_LOCK_ORPHANED`, `LK_LOCK_RECOVERY_BLOCKED`, and `LK_UNSUPPORTED_RECORD` for an unknown record or an exhausted
/// counter or revision.
pub fn acquire(
    existing: Option<&WriterLockRecord>,
    floor: u64,
    req: &AcquireRequest,
) -> Result<Transition, LkRefusal> {
    let (tombstone, revision) = match existing {
        None => (0, 0),
        Some(rec) => {
            check_format(rec)?;
            match rec.state {
                WriterLockState::Released => (rec.fencing_counter.get(), rec.record_revision),
                WriterLockState::Active => {
                    let replay = rec.kind == LockKind::Workflow
                        && rec.owner_principal == req.principal
                        && rec.idempotency.iter().any(|e| {
                            e.op == LockAction::Acquire
                                && e.key_digest == req.idempotency_key_digest
                        });
                    if replay {
                        return Ok(Transition {
                            record: rec.clone(),
                            changed: false,
                        });
                    }
                    // SEAM-06 INV-LK-02: at most one session holds an active lock per identity
                    return Err(LkRefusal::LockHeld);
                }
                WriterLockState::Orphaned => return Err(LkRefusal::LockOrphaned),
                WriterLockState::RecoveryBlocked => return Err(LkRefusal::LockRecoveryBlocked),
                WriterLockState::Unknown(_) => return Err(LkRefusal::UnsupportedRecord),
            }
        }
    };
    // SEAM-06 INV-LK-03: the counter starts above every counter ever issued for the identity (tombstone and floor),
    // checked, never wrapping
    let counter = tombstone
        .max(floor)
        .checked_add(1)
        .and_then(FencingCounter::new)
        .ok_or(LkRefusal::UnsupportedRecord)?;
    Ok(Transition {
        record: WriterLockRecord {
            format_version: FORMAT_VERSION,
            kind: LockKind::Workflow,
            state: WriterLockState::Active,
            owner_principal: req.principal,
            owner_session: req.session,
            client_session_label: req.client_session_label.clone(),
            fencing_counter: counter,
            acquired_epoch: req.namespace_epoch,
            base_generation: req.base_generation,
            last_published_generation: None,
            lock_policy_generation: req.lock_policy_generation,
            token_key_generation: req.token_key_generation,
            heartbeat_seq: 0,
            heartbeat_interval_ms: req.heartbeat_interval_ms,
            orphan_after_ms: req.orphan_after_ms,
            acquired_at: req.now,
            last_heartbeat_at: req.now,
            state_changed_at: req.now,
            // a new lock starts a new replay window: an acquire key of an earlier lock never replays this one
            idempotency: vec![IdempotencyEntry {
                key_digest: req.idempotency_key_digest,
                op: LockAction::Acquire,
            }],
            record_revision: next_revision(revision)?,
        },
        changed: true,
    })
}

/// The §3.9 rows 6-8 match of a presented token against an active workflow record.
fn match_owner(
    rec: &WriterLockRecord,
    presented: &LockTokenPayload,
    caller: PrincipalId,
) -> Result<(), LkRefusal> {
    // SEAM-06 INV-LK-09: another principal is refused as "held", indistinguishable from presenting no token (§3.9 row 6)
    if caller != rec.owner_principal {
        return Err(LkRefusal::LockHeld);
    }
    // SEAM-06 INV-LK-05: a token of another lock kind, owner, session or counter is fenced (§3.9 row 7)
    if rec.kind != LockKind::Workflow
        || !presented.workflow
        || presented.owner_principal_id != rec.owner_principal
        || presented.lock_session_id != rec.owner_session
        || presented.fencing_counter != rec.fencing_counter
    {
        return Err(LkRefusal::Fenced);
    }
    Ok(())
}

/// `heartbeat(token)` (§3.7, §3.11): an active lock whose token matches owner, session, counter and epoch advances
/// `heartbeat_seq`. A heartbeat never reactivates an orphaned or recovery-blocked lock, and never revives a released one.
///
/// Re-sealing the token under a newer ring key is the issuer's step after this transition (§3.8 rotation rule).
///
/// # Errors
/// `LK_LOCK_ORPHANED`, `LK_LOCK_RECOVERY_BLOCKED`, `LK_FENCED` (released, or another session or counter),
/// `LK_LOCK_HELD` (another principal), `LK_NAMESPACE_EPOCH_STALE` (token or lock epoch ≠ `current_epoch`), and
/// `LK_UNSUPPORTED_RECORD`.
pub fn heartbeat(
    rec: &WriterLockRecord,
    presented: &LockTokenPayload,
    caller: PrincipalId,
    current_epoch: NamespaceEpoch,
    now: UnixMillis,
) -> Result<Transition, LkRefusal> {
    check_format(rec)?;
    match rec.state {
        WriterLockState::Active => {}
        // SEAM-06 INV-LK-07: a heartbeat never reactivates; only reconcile does, with a new counter
        WriterLockState::Orphaned => return Err(LkRefusal::LockOrphaned),
        WriterLockState::RecoveryBlocked => return Err(LkRefusal::LockRecoveryBlocked),
        // a released lock is gone for its old token (§3.9 row 4)
        WriterLockState::Released => return Err(LkRefusal::Fenced),
        WriterLockState::Unknown(_) => return Err(LkRefusal::UnsupportedRecord),
    }
    match_owner(rec, presented, caller)?;
    // SEAM-06 INV-LK-37: epochs compare by exact equality (§3.9 row 8; a stale lock reconciles first)
    if presented.namespace_epoch != current_epoch || rec.acquired_epoch != current_epoch {
        return Err(LkRefusal::NamespaceEpochStale);
    }
    let mut next = rec.clone();
    next.heartbeat_seq = rec
        .heartbeat_seq
        .checked_add(1)
        .ok_or(LkRefusal::UnsupportedRecord)?;
    next.last_heartbeat_at = now;
    next.record_revision = next_revision(rec.record_revision)?;
    Ok(Transition {
        record: next,
        changed: true,
    })
}

/// Owner `release(token)` (§3.7, §3.12): an active lock whose token matches becomes a released tombstone that keeps
/// its fencing counter and `last_published_generation`. A retry with the same token against that tombstone returns
/// it unchanged (`changed == false`).
///
/// The caller must first establish that no publication attempt under this counter is in doubt (§3.12 rule 1, SEAM-05
/// `reconcile(commit_id)`); this function cannot see `CommitId`s.
///
/// # Errors
/// As [`heartbeat`]; a tombstone whose session or counter differs from the token is `LK_FENCED`.
pub fn release(
    rec: &WriterLockRecord,
    presented: &LockTokenPayload,
    caller: PrincipalId,
    current_epoch: NamespaceEpoch,
    now: UnixMillis,
) -> Result<Transition, LkRefusal> {
    check_format(rec)?;
    match rec.state {
        WriterLockState::Active => {}
        WriterLockState::Released => {
            // SEAM-06 INV-LK-18: release is idempotent: the same token against its own tombstone is the original
            // success; anything else is a stale token (§3.9 row 4)
            let same = rec.kind == LockKind::Workflow
                && presented.workflow
                && caller == rec.owner_principal
                && presented.owner_principal_id == rec.owner_principal
                && presented.lock_session_id == rec.owner_session
                && presented.fencing_counter == rec.fencing_counter;
            return if same {
                Ok(Transition {
                    record: rec.clone(),
                    changed: false,
                })
            } else {
                Err(LkRefusal::Fenced)
            };
        }
        WriterLockState::Orphaned => return Err(LkRefusal::LockOrphaned),
        WriterLockState::RecoveryBlocked => return Err(LkRefusal::LockRecoveryBlocked),
        WriterLockState::Unknown(_) => return Err(LkRefusal::UnsupportedRecord),
    }
    match_owner(rec, presented, caller)?;
    if presented.namespace_epoch != current_epoch || rec.acquired_epoch != current_epoch {
        return Err(LkRefusal::NamespaceEpochStale);
    }
    let mut next = rec.clone();
    // SEAM-06 INV-LK-03: the tombstone keeps the counter, so the next acquire starts above it
    next.state = WriterLockState::Released;
    next.state_changed_at = now;
    next.record_revision = next_revision(rec.record_revision)?;
    Ok(Transition {
        record: next,
        changed: true,
    })
}

/// Orphan detection by observation (§3.11 steps 2-4): an active lock becomes orphaned only when the observer saw this
/// same `heartbeat_seq` at this same `record_revision` (the CAS of step 3) and at least `orphan_after_ms` of its own
/// local elapsed time has passed since (`elapsed_ms`, read from the observer's monotonic clock, never a wall clock).
/// Anything else returns the record unchanged (`changed == false`): a heartbeat or any other write since the
/// observation, too little elapsed time, or a lock that is not active.
///
/// The caller commits the orphaned record only in the transaction that read `rec`, written at the revision read (so
/// a heartbeat that commits in between conflicts it), and only together with the reconcile or break it serves (slice
/// 3: orphaning at the use site; the sweeper job of §3.11 step 1 is owed).
///
/// # Errors
/// `LK_UNSUPPORTED_RECORD` for an unknown record, or an exhausted revision.
pub fn orphan(
    rec: &WriterLockRecord,
    observed_seq: u64,
    observed_revision: u64,
    elapsed_ms: u64,
    now: UnixMillis,
) -> Result<Transition, LkRefusal> {
    check_format(rec)?;
    // SEAM-06 INV-LK-36: an unchanged heartbeat_seq (and revision) over observer-local elapsed time, compared here
    // with the record read in the caller's transaction; never a wall clock, never early
    let due = rec.state == WriterLockState::Active
        && rec.kind == LockKind::Workflow
        && rec.heartbeat_seq == observed_seq
        && rec.record_revision == observed_revision
        && elapsed_ms >= u64::from(rec.orphan_after_ms);
    if !due {
        return Ok(Transition {
            record: rec.clone(),
            changed: false,
        });
    }
    let mut next = rec.clone();
    // SEAM-06 INV-LK-06: lost contact orphans a lock, never releases it; the counter and session are kept
    next.state = WriterLockState::Orphaned;
    next.state_changed_at = now;
    next.record_revision = next_revision(rec.record_revision)?;
    Ok(Transition {
        record: next,
        changed: true,
    })
}

/// An owner `reconcile(reactivate)` request (§3.7, §3.11), already authorized (`nvstx:WriterLockReconcile`), with the
/// presented old token opened and matched to the identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReconcileRequest<'a> {
    /// The authenticated caller; must be the record's owner principal.
    pub caller: PrincipalId,
    /// The old token's payload (the lock's current owner, session and counter).
    pub presented: &'a LockTokenPayload,
    /// A fresh random session for the reactivated lock (the caller's CSPRNG).
    pub session: LockSessionId,
    /// The digest of the request's idempotency identity.
    pub idempotency_key_digest: [u8; 32],
    /// The namespace epoch read in this transaction; the reactivated lock is held under it.
    pub namespace_epoch: NamespaceEpoch,
    /// The effective lock-policy generation read in this transaction.
    pub lock_policy_generation: LockPolicyGeneration,
    /// The ring key the new token will be sealed under.
    pub token_key_generation: LockTokenKeyGeneration,
    /// Informational.
    pub now: UnixMillis,
}

/// Owner `reconcile(reactivate)` (§3.7 row "orphaned → reconcile reactivate", §3.11): an orphaned lock whose old token
/// names its owner, session and counter becomes active again under a new session with counter + 1, so any pre-orphan
/// in-flight I/O under the old counter is fenced. An active lock reconciled again by its owner with the same
/// idempotency key is a replay (`changed == false`).
///
/// The caller orphans an active lock first ([`orphan`]) in the same transaction; this function never orphans. Resolving
/// the old counter's in-doubt publications (§3.11) is owed with the PUT under a lock (slice 3 step 3): until then no
/// publication runs under a lock token, so none can be in doubt.
///
/// # Errors
/// `LK_LOCK_HELD` (an active lock, or another principal), `LK_FENCED` (a released lock, or a token of another kind,
/// owner, session, counter or epoch), `LK_LOCK_RECOVERY_BLOCKED` (not served yet), and `LK_UNSUPPORTED_RECORD` for an
/// unknown record or an exhausted counter or revision.
pub fn reconcile(
    rec: &WriterLockRecord,
    req: &ReconcileRequest<'_>,
) -> Result<Transition, LkRefusal> {
    check_format(rec)?;
    match rec.state {
        WriterLockState::Orphaned => {}
        WriterLockState::Active => {
            let replay = rec.kind == LockKind::Workflow
                && rec.owner_principal == req.caller
                && rec.idempotency.iter().any(|e| {
                    e.op == LockAction::Reconcile && e.key_digest == req.idempotency_key_digest
                });
            if replay {
                return Ok(Transition {
                    record: rec.clone(),
                    changed: false,
                });
            }
            // SEAM-06 INV-LK-07: an active lock is not reconciled; it is held by its session
            return Err(LkRefusal::LockHeld);
        }
        WriterLockState::RecoveryBlocked => return Err(LkRefusal::LockRecoveryBlocked),
        // a released lock is gone for its old token (§3.9 row 4)
        WriterLockState::Released => return Err(LkRefusal::Fenced),
        WriterLockState::Unknown(_) => return Err(LkRefusal::UnsupportedRecord),
    }
    match_owner(rec, req.presented, req.caller)?;
    // SEAM-06 INV-LK-37: the old token names the epoch the lock was held under, compared by equality
    if req.presented.namespace_epoch != rec.acquired_epoch {
        return Err(LkRefusal::Fenced);
    }
    // SEAM-06 INV-LK-03: reactivate is counter + 1, checked, never wrapping
    let counter = rec
        .fencing_counter
        .get()
        .checked_add(1)
        .and_then(FencingCounter::new)
        .ok_or(LkRefusal::UnsupportedRecord)?;
    let mut next = rec.clone();
    // SEAM-06 INV-LK-07: only reconcile reactivates, with a new counter and a new session
    next.state = WriterLockState::Active;
    next.owner_session = req.session;
    next.fencing_counter = counter;
    next.acquired_epoch = req.namespace_epoch;
    next.lock_policy_generation = req.lock_policy_generation;
    next.token_key_generation = req.token_key_generation;
    next.heartbeat_seq = 0;
    next.last_heartbeat_at = req.now;
    next.state_changed_at = req.now;
    // a new session starts a new replay window: no earlier key replays it
    next.idempotency = vec![IdempotencyEntry {
        key_digest: req.idempotency_key_digest,
        op: LockAction::Reconcile,
    }];
    next.record_revision = next_revision(rec.record_revision)?;
    Ok(Transition {
        record: next,
        changed: true,
    })
}

/// `administrative-break(expected_counter, reason)` of an orphaned lock (§3.7 row "orphaned → administrative-break",
/// §3.11): released, counter + 1. The caller has the decision's `nvstx:WriterLockBreak` grant (never the owner-only
/// evaluator's) and records the reason in the audit event; this function checks only the lock's state and the counter.
///
/// The caller orphans an active lock first ([`orphan`]) in the same transaction; an active lock is never broken here.
///
/// # Errors
/// `LK_LOCK_HELD` (an active lock), `LK_FENCED` (a released lock, or `expected_counter` not the record's counter),
/// `LK_LOCK_RECOVERY_BLOCKED` (not served yet), and `LK_UNSUPPORTED_RECORD` for an unknown record or an exhausted
/// counter or revision.
pub fn break_lock(
    rec: &WriterLockRecord,
    expected_counter: u64,
    now: UnixMillis,
) -> Result<Transition, LkRefusal> {
    check_format(rec)?;
    match rec.state {
        WriterLockState::Orphaned => {}
        WriterLockState::Active => return Err(LkRefusal::LockHeld),
        WriterLockState::RecoveryBlocked => return Err(LkRefusal::LockRecoveryBlocked),
        WriterLockState::Released => return Err(LkRefusal::Fenced),
        WriterLockState::Unknown(_) => return Err(LkRefusal::UnsupportedRecord),
    }
    // SEAM-06 INV-LK-08: a break names the counter it breaks; another incarnation of the lock is fenced
    if expected_counter != rec.fencing_counter.get() {
        return Err(LkRefusal::Fenced);
    }
    // SEAM-06 INV-LK-03: a break is counter + 1, so the broken owner's token and in-flight I/O are fenced
    let counter = rec
        .fencing_counter
        .get()
        .checked_add(1)
        .and_then(FencingCounter::new)
        .ok_or(LkRefusal::UnsupportedRecord)?;
    let mut next = rec.clone();
    next.state = WriterLockState::Released;
    next.fencing_counter = counter;
    next.state_changed_at = now;
    next.record_revision = next_revision(rec.record_revision)?;
    Ok(Transition {
        record: next,
        changed: true,
    })
}
