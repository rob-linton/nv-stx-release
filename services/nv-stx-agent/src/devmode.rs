//! The development-mode state machine of SEAM-19 §3.21 (MASTER_PLAN §9.4.17 task 2, §9.4.18 tasks 2-3): the node's
//! persisted `(NodeMode, DevelopmentEpoch)`, the local enable and disable transitions behind `agent.admin.local`
//! ([`crate::mgmt::admin`]), the precondition evaluation, and the mode the package verification policy reads.
//!
//! - **State.** Loaded at start from the host journal's `0x8050` records (`NEVER_ENTERED` when there are none) through
//!   the same reader as the identity floors ([`crate::identity_floors::persisted_mode`]), so the floors and the mode
//!   can never disagree without the start failing. Mode is never a configuration key (INV-DEP-14).
//! - **Enable** (`Production` or `ProductionIneligible` only): every precondition in one evaluation under the state's
//!   write lock; a refusal names every failed check (SEAM-17 §3.18.2 `params.reasons[]`), writes only its
//!   `dev.mode.refused` audit record and changes nothing. Then, in order (INV-DEP-17): the in-memory state becomes
//!   `EnteringDevelopment` (production admission denied: the package policy reads `Production` in every state but
//!   `Development`), one `LocalOnly` batch persists the `0x8013` floor advance, the `0x8050` record `Development` at
//!   epoch + 1 and the `dev.mode.enable` audit record (one `fdatasync`), and only after it is durable does the state
//!   become `Development`. A failed batch restores the earlier state and answers the persistence code; nothing is 2xx.
//! - **Disable** (`Development` only; S1.8 task 7): one batch persists `Disabling` at epoch + 1 first (INV-DEP-18),
//!   with its floor advance and its `dev.mode.disable` record; the state is then `Disabling`. In the same request the
//!   §3.21 disable sequence runs ([`DISABLE_STEPS`], in order, under the state's write lock), and a second batch
//!   persists `ProductionIneligible` at the same epoch (ruling R1: epoch + 1 at every enable and every disable, not per
//!   step) with its floor advance and its `dev.mode.ineligible` record. The request answers 202 with the view. A
//!   failed second batch answers its persistence code and leaves the node in `Disabling`, which keeps the production
//!   verification policy and refuses an enable (`transition_not_allowed`, ruling R7); an agent that starts in
//!   `Disabling` runs the sequence again (every step is idempotent) and reaches `ProductionIneligible` (ruling R5), so
//!   an interrupted disable never reports `Production`. `ProductionIneligible` is requalification pending: management
//!   and recovery only, never production-eligible (DEV-4 requalifies).
//! - **The steps today** (ruling R4): this build has no role service or supervisor channel (no `FenceEpoch` to send), no
//!   debugger, `debug-tool` installation or test job, no development session, `DevBinding` or console channel, no
//!   transfer and no attached disposable data or key context, so each of those steps is a logged no-op naming that
//!   build fact; "mark unsigned installations ineligible" is derived, never written (ruling R2,
//!   [`crate::mgmt::package`]). `revoke_development_capabilities` has one real effect, the destruction of the
//!   development root (S1.8 task 5, below). A `0x0051` grant ([`DevMode::create_grant`]) needs no revocation step: it
//!   names its epoch, and the disable's epoch + 1 makes it stale for the helper. No step claims a revocation that did
//!   not happen.
//! - **Grants** (WP-D1-05 task 5, XO ruling (A); [`DevMode::create_grant`]): in `Development` only, one `0x0051` record
//!   and its `dev.grant.create` audit record in one `LocalOnly` batch, under the state's write lock; never written by
//!   the enable path, and never touching the mode, the floors or the development root.
//! - **The development root** (SEAM-13 OD-ID-17 (c); S1.8 task 5, the SEAM-13 owner's rulings Q1-Q5). The card's
//!   `dev-<id>` issuing CA ([`nv_stx_identity::cert::dev_root`]) lives in [`DEV_IDENTITY_DIR`] (0700, files 0600, owner
//!   the agent's uid). It is created in the enable's effects only after the epoch + 1 `0x8050` batch is durable, held
//!   while the node is in `Development`, reloaded from the store by an agent that starts in `Development`, and
//!   destroyed (unlink each file, `rmdir` the store, `fsync` its parent) by the disable step
//!   `revoke_development_capabilities`, before
//!   `ProductionIneligible` is persisted. A root that cannot be created or reloaded in `Development` is a typed fault
//!   ([`RootFault`]): the node stays in `Development` (the mode record is durable and is never rolled back) and
//!   issuance is refused ([`DevMode::dev_root`]) until the next entry creates a new root. No route or CLI issues
//!   leaves in this build (no DEV-0 caller); the status view carries no root field (SEAM-17 §3.18.3 has none), so the
//!   trust domain and the root's SHA-256 fingerprint are logged at creation and at reload.
//! - **Lock order.** The state's lock, then the floors' (then the journal). A package verification takes the state's
//!   read lock after its own lock and holds it across its stale-epoch check and its append, so a transition can never
//!   land between the two.
//!
//! **Preconditions** (SEAM-17 §3.18.2's eight names). Only `dedicated_card` has a live source in this build (the
//! node.toml declaration read at start). Each other check rests on a stated build fact, given beside it:
//! the agent starts no role service (the supervisor is a later slice), links no KMS client and no cluster join, maps
//! no registered memory and attaches no pool. Where the agent does hold state that bears on a check (the identity
//! floors' `cluster_id` and admitted roles), the check also reads it and fails closed.
//!
//! Residuals (in the PR body): the 202 carries no `0x0040` operation; `disposable_data_area`, the request's
//! `reason` and the peer's tty are validated and logged but not persisted (`0x8050` v1 has no key for them).
// The fold reads untrusted on-disk bytes (through the codec): no panic, truncation or overflow (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

pub(crate) mod audit;
#[cfg(test)]
pub(crate) mod tests;

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Instant;

use aws_lc_rs::rand::SystemRandom;
use nv_stx_config::dev_grant_record::{
    self as grant_rec, DebugCapability, DevelopmentGrantRecord, TargetKind,
};
use nv_stx_config::devmode::NodeMode;
use nv_stx_config::devmode_record::DevelopmentModeRecord;
use nv_stx_errors::{ErrorCode, err, id, mgt};
use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::{AgentIdentity, DevRoot, DevRootError};
use nv_stx_identity::floors::{FloorError, FloorStore};
use nv_stx_package::verify::AdmissionMode;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{DebugGrantId, NodeId};
use serde::Serialize;

use crate::bootstrap_store::Journal;
use crate::identity_floors::{JournalFloorStore, ModeWriteError, mode_records, persisted_mode};
use crate::journal::store::PersistPhase;
use crate::mgmt::listener::OsEntropy;

pub(crate) use audit::Peer;
use audit::{ACTION_DISABLE, ACTION_ENABLE, ACTION_GRANT, DevEvent};

/// SEAM-17 §3.18.2's precondition names, in its table order.
pub(crate) const CHECKS: [&str; 8] = [
    "dedicated_card",
    "dedicated_target",
    "no_production_membership",
    "no_customer_credentials",
    "no_key_leases",
    "no_active_work",
    "no_attached_customer_data",
    "no_unsafe_dma",
];
/// The reason an enable from a state the transition does not leave from carries (not one of the eight; seam note).
pub(crate) const TRANSITION_NOT_ALLOWED: &str = "transition_not_allowed";
/// The longest `reason` and `disposable_data_area` (SEAM-17 §3.18.2 "text ≤ 256").
pub(crate) const MAX_TEXT_BYTES: usize = 256;
/// The history tail the status view carries.
const HISTORY_TAIL: usize = 16;
/// The SEAM-19 §3.21 disable sequence between the durable `Disabling` record and `ProductionIneligible`, in its order,
/// each step with the effect it has in this build (S1.8 task 7, ruling R4). A later PR that adds an effect replaces its
/// step's no-op in [`DevMode::disable_step`]; the status view names these as the transition's remaining steps.
pub(crate) const DISABLE_STEPS: [(&str, &str); 6] = [
    (
        "fence_roles",
        "no-op: no role service and no supervisor channel under this agent, so no FenceEpoch to send",
    ),
    (
        "stop_debug_attachments",
        "no-op: no debugger, no installed debug-tool artifact and no test job in this build",
    ),
    (
        "revoke_development_capabilities",
        "destroys the development root (SEAM-13 OD-ID-17: unlink its files, then fsync the directory); no development \
         session, DevBinding or console channel exists in this build, and a DebugGrant is stale at the new epoch",
    ),
    (
        "drain_transfers",
        "no-op: no transfer and no registered memory under this agent",
    ),
    (
        "mark_unsigned_ineligible",
        "derived: a development-verified staged artifact is eligible only in Development at its epoch, so it is \
         ineligible from the Disabling record on; nothing is rewritten",
    ),
    (
        "detach_disposable_data",
        "no-op: the disposable data area is validated and logged at enable, never attached; no key context exists",
    ),
];

/// Where the development root lives on a card: inside the agent's own StateDirectory (`/var/lib/nv-stx/agent`, 0700
/// `nvstx-agent`, writable under `ProtectSystem=strict` with no provisioning), as `dev-identity/` (0700, files 0600).
/// The store exists only while a root does: created at enable after the durable batch, removed (directory included)
/// at disable before `ProductionIneligible`, and removed at start outside development mode (SEAM-13 OD-ID-17 Q1 as
/// changed by its owner on 7 November 2026; XO ruling (a) the same day: `/var/lib/nv-stx/dev/` would need provisioning
/// that `prepare` cannot do without breaking SEAM-19 §3.9's "exists only in development mode"). It is not part of
/// any agent state export or backup set (none exists in this build). A `bed-probe-root` build with a state root uses
/// `<state root>/dev-identity`.
pub(crate) const DEV_IDENTITY_DIR: &str = "/var/lib/nv-stx/agent/dev-identity";

/// Why the agent holds no usable development root while in `Development` (module doc, "The development root").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RootFault {
    /// The store holds no root (a creation that failed before any file, or files removed behind the agent).
    Missing,
    /// A partial or damaged root, never repaired.
    Corrupt,
    /// The store could not be used: permissions, owner, a filesystem or CSPRNG failure.
    Unavailable,
}

impl RootFault {
    fn of(e: &DevRootError) -> Self {
        match e {
            DevRootError::Missing => RootFault::Missing,
            DevRootError::Corrupt(_) => RootFault::Corrupt,
            _ => RootFault::Unavailable,
        }
    }
}

/// The development root as the agent holds it.
enum RootSlot {
    /// Not in `Development`: no root is held.
    Absent,
    /// The root of the current `Development` entry.
    Ready(Arc<DevRoot>),
    /// In `Development` without a usable root: issuance is refused, the node stays in `Development`.
    Faulted(RootFault),
}

/// Why [`DevMode::dev_root`] refuses issuance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RootRefusal {
    /// The node is not in `Development` (a `dev-*` leaf is issued in no other state).
    NotInDevelopment,
    /// In `Development`, but the root is missing or damaged.
    Fault(RootFault),
}

/// The node's mode and epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ModeState {
    /// The SEAM-19 §3.21 state.
    pub(crate) mode: NodeMode,
    /// The current development epoch.
    pub(crate) epoch: DevelopmentEpoch,
}

impl ModeState {
    /// The package verification policy of this state (SEAM-19 INV-DEP-11, INV-DEP-14): `Development { epoch }` only in
    /// `Development`; `Production` in every other state, the transitional ones and `ProductionIneligible` included.
    pub(crate) fn admission(self) -> AdmissionMode {
        match (self.mode, NonZeroU64::new(self.epoch.get())) {
            (NodeMode::Development, Some(epoch)) => AdmissionMode::Development { epoch },
            _ => AdmissionMode::Production,
        }
    }
}

/// One evaluated precondition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct Check {
    /// The SEAM-17 §3.18.2 name.
    pub(crate) check: &'static str,
    /// Whether it passed; `None` when only the enable request can decide it (the disposable data area).
    pub(crate) passed: Option<bool>,
    /// Where the answer comes from.
    pub(crate) source: &'static str,
}

/// An enable request after its body was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnableRequest {
    /// The disposable data area's reference (`None` when absent: `no_attached_customer_data` then fails).
    pub(crate) disposable_data_area: Option<String>,
    /// The operator's reason.
    pub(crate) reason: String,
}

/// Why a transition was refused, or did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refused {
    /// `state_conflict` `MGT_MODE_ENTRY_REJECTED`, with every failed check in `reasons` and the current mode.
    Entry {
        /// The failed checks (or [`TRANSITION_NOT_ALLOWED`]).
        reasons: Vec<&'static str>,
        /// The mode at the refusal.
        mode: NodeMode,
    },
    /// A disable outside `Development`: `MGT_DEV_MODE_REQUIRED`.
    NotInDevelopment,
    /// Any other failure, rendered with this code (persistence, an unknown outcome, damage).
    Code(ErrorCode),
    /// A refused request field, rendered with this code, the field and a reason (the grant's `pid`).
    Field {
        /// The code.
        code: ErrorCode,
        /// The request member.
        field: &'static str,
        /// Why, for `params.reason`.
        reason: &'static str,
    },
}

/// A grant request after its body was checked ([`crate::mgmt::admin`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GrantRequest {
    /// The target's build.
    pub(crate) target_build: ArtifactDigest,
    /// The target's pid, ≥ 1.
    pub(crate) pid: u32,
    /// Non-empty, strictly ascending.
    pub(crate) capabilities: Vec<DebugCapability>,
    /// Within the codec's ttl bound.
    pub(crate) ttl_ms: u64,
    /// Provider or plugin.
    pub(crate) target_kind: TargetKind,
}

/// The 201 answer of a grant: what the `0x0051` record persisted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct GrantView {
    /// `db_…`.
    pub(crate) grant_id: String,
    /// The epoch it binds, a decimal string (SEAM-02 §3.8).
    pub(crate) development_epoch: String,
    /// `sha256:<64 hex>`.
    pub(crate) target_build: String,
    /// The target's pid.
    pub(crate) pid: u32,
    /// The capability names, in code order.
    pub(crate) capabilities: Vec<&'static str>,
    /// The lifetime.
    pub(crate) ttl_ms: u64,
}

/// Why the target's start time could not be read; each refuses the grant before any write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PidFault {
    /// `/proc/<pid>` does not exist.
    NotRunning,
    /// `/proc/<pid>/stat` exists but cannot be read.
    Unreadable,
    /// It was read but field 22 does not parse.
    Unparsable,
}

impl PidFault {
    /// The `params.reason` text.
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            PidFault::NotRunning => "the pid is not running",
            PidFault::Unreadable => "the pid's /proc stat cannot be read",
            PidFault::Unparsable => "the pid's /proc stat start time does not parse",
        }
    }
}

/// What a grant reads from the host: the target's process instance, the boot and the monotonic clock. Production is
/// [`ProcHost`]; a test injects faults.
pub(crate) trait GrantHost {
    /// The target's `/proc/<pid>/stat` field 22.
    fn start_time_ticks(&self, pid: u32) -> Result<u64, PidFault>;
    /// The kernel's boot_id.
    fn boot_id(&self) -> Option<[u8; 16]>;
    /// CLOCK_BOOTTIME in ms.
    fn boottime_ms(&self) -> Option<u64>;
}

/// The host's `/proc`, read with a bound: `/proc/<pid>/stat`, `/proc/sys/kernel/random/boot_id` and `/proc/uptime`,
/// whose first field is CLOCK_BOOTTIME (the agent's rustix has `fs` only, so `clock_gettime` is not linked; the
/// helper reads the same file, so both ends use one clock).
pub(crate) struct ProcHost;

/// The most bytes read from one `/proc` text file.
const MAX_PROC_TEXT: u64 = 64 << 10;

/// Reads at most [`MAX_PROC_TEXT`] bytes of `path`.
fn read_proc_text(path: &str) -> std::io::Result<String> {
    use std::io::Read;
    let mut s = String::new();
    std::fs::File::open(path)?
        .take(MAX_PROC_TEXT)
        .read_to_string(&mut s)?;
    Ok(s)
}

impl GrantHost for ProcHost {
    fn start_time_ticks(&self, pid: u32) -> Result<u64, PidFault> {
        let path = format!("/proc/{pid}/stat");
        let text = read_proc_text(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => PidFault::NotRunning,
            // ESRCH: the process exited while it was read
            _ if e.raw_os_error() == Some(3) => PidFault::NotRunning,
            std::io::ErrorKind::InvalidData => PidFault::Unparsable,
            _ => PidFault::Unreadable,
        })?;
        grant_rec::stat_start_time_ticks(&text).ok_or(PidFault::Unparsable)
    }

    fn boot_id(&self) -> Option<[u8; 16]> {
        grant_rec::parse_boot_id(&read_proc_text("/proc/sys/kernel/random/boot_id").ok()?)
    }

    fn boottime_ms(&self) -> Option<u64> {
        grant_rec::boottime_ms_from_uptime(&read_proc_text("/proc/uptime").ok()?)
    }
}

/// One `0x8050` record in the status view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct TransitionRecordView {
    /// The mode the record entered.
    pub(crate) mode: NodeMode,
    /// Its epoch, a decimal string (SEAM-02 §3.8).
    pub(crate) development_epoch: String,
    /// The uid that asked.
    pub(crate) actor_uid: u32,
    /// The frame's journal seq, a decimal string.
    pub(crate) journal_seq: String,
}

/// An unfinished transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct TransitionView {
    /// The state it is in.
    pub(crate) step: NodeMode,
    /// The §3.21 steps still owed.
    pub(crate) remaining: Vec<&'static str>,
}

/// One production re-entry requirement (SEAM-17 §3.18.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ReentryRequirement {
    /// Its name.
    pub(crate) requirement: &'static str,
    /// `pending`: nothing in this build completes one.
    pub(crate) state: &'static str,
}

/// The read-only projection `GET /local/v1/development` answers (SEAM-17 §3.18.2, §3.18.3), plus the precondition
/// evaluation and the history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct DevelopmentModeView {
    /// The SEAM-19 state.
    pub(crate) mode: NodeMode,
    /// The current epoch, a decimal string.
    pub(crate) development_epoch: String,
    /// The unfinished transition, if any.
    pub(crate) transition: Option<TransitionView>,
    /// False from the first enable until requalification (none in this build).
    pub(crate) production_eligible: bool,
    /// What a return to production needs.
    pub(crate) reentry_requirements: Vec<ReentryRequirement>,
    /// `production_signed` or `development_unsigned_allowed`.
    pub(crate) verification_policy: &'static str,
    /// Debug grants: not counted yet, always 0 (the count over the `0x0051` records is owed).
    pub(crate) active_debug_grants: u32,
    /// The last `0x8050` records, oldest first.
    pub(crate) history: Vec<TransitionRecordView>,
    /// The eight checks as an enable would evaluate them now.
    pub(crate) preconditions: Vec<Check>,
}

/// The development-mode state machine (module doc).
pub(crate) struct DevMode {
    cell: RwLock<ModeState>,
    floors: JournalFloorStore,
    journal: Arc<Mutex<dyn Journal>>,
    node: [u8; 16],
    dedicated_card: bool,
    origin: Instant,
    wall_origin_ms: u64,
    dev_identity: PathBuf,
    root: Mutex<RootSlot>,
    /// The card agent's `agent` leaf and key of the current entry (WP-D3-17, XO ruling (i)): issued from the root when
    /// it is created or reloaded, held in memory only (a restart in `Development` issues a new one), dropped with the
    /// root. Taken after `root` when both are held.
    agent: Mutex<Option<Arc<AgentIdentity>>>,
}

impl std::fmt::Debug for DevMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevMode")
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

/// The code a failed transition write renders.
fn write_code(e: &ModeWriteError) -> ErrorCode {
    match e {
        ModeWriteError::Journal(c) => *c,
        ModeWriteError::Record => err::ERR_INTERNAL,
        ModeWriteError::Floors(f) => match f {
            FloorError::Rollback { .. } | FloorError::Immutable { .. } => id::ID_FLOOR_ROLLBACK,
            FloorError::Unavailable => mgt::MGT_LOCAL_PERSIST_FAILED,
            FloorError::OutcomeUnknown => err::ERR_OUTCOME_UNKNOWN,
            _ => err::ERR_INTERNAL,
        },
    }
}

/// Whether `s` is 1-256 bytes of printable ASCII.
pub(crate) fn printable(s: &str) -> bool {
    (1..=MAX_TEXT_BYTES).contains(&s.len()) && s.bytes().all(|b| (0x20..0x7f).contains(&b))
}

impl DevMode {
    /// The state machine over the node's host journal and identity floors, in the state the journal's `0x8050` records
    /// persist; `dedicated_card` is node.toml's `[development] dedicated_card`.
    ///
    /// A node found in `Disabling` (a disable interrupted before its `ProductionIneligible` batch) resumes the disable
    /// sequence here, before any request is served (S1.8 task 7, ruling R5); if that fails it stays in `Disabling`, with
    /// the production policy, and the failure is logged. A node found in `Development` reloads its development root
    /// from `dev_identity` ([`DEV_IDENTITY_DIR`] on a card); a missing or damaged root is a [`RootFault`], logged, and
    /// the node stays in `Development` with issuance refused.
    ///
    /// # Errors
    /// The floor reader's refusal of the `0x8050` history (the identity start refuses the same journal first), or
    /// `Unavailable` for a poisoned journal lock.
    pub(crate) fn open(
        floors: JournalFloorStore,
        journal: Arc<Mutex<dyn Journal>>,
        node: [u8; 16],
        dedicated_card: bool,
        wall_origin_ms: u64,
        dev_identity: PathBuf,
    ) -> Result<Self, FloorError> {
        let ((mode, epoch), actor_uid) = {
            let j = journal.lock().map_err(|_| FloorError::Unavailable)?;
            let last_actor = mode_records(j.frames())?
                .last()
                .map_or(0, |(_, r)| r.actor_uid);
            (persisted_mode(j.frames())?, last_actor)
        };
        let dev = Self {
            cell: RwLock::new(ModeState { mode, epoch }),
            floors,
            journal,
            node,
            dedicated_card,
            origin: Instant::now(),
            wall_origin_ms,
            dev_identity,
            root: Mutex::new(RootSlot::Absent),
            agent: Mutex::new(None),
        };
        match mode {
            NodeMode::Disabling => dev.resume_disable(actor_uid),
            NodeMode::Development => dev.reload_root(),
            _ => dev.remove_stray_root(),
        }
        Ok(dev)
    }

    /// Crash safety (the SEAM-13 owner's condition of 7 November 2026): an agent starting in a mode other than
    /// `Development` or `Disabling` removes a development root store it finds (a crash between the enable batch and
    /// a later removal, an older agent's leftover, a restored state tree) with the same sequence as the disable step,
    /// and logs one warning. It runs inside `open`, before any request is served or any key is read. A failed removal
    /// is logged; the root is never loaded or used outside `Development` either way (`dev_root` refuses).
    fn remove_stray_root(&self) {
        if std::fs::symlink_metadata(&self.dev_identity).is_err() {
            return;
        }
        match DevRoot::destroy(&self.dev_identity) {
            Ok(removed) => tracing::warn!(
                f.files_removed = removed,
                "development mode: a development root store was found outside development mode and removed \
                 (SEAM-13 OD-ID-17)"
            ),
            Err(e) => tracing::warn!(
                error = %e,
                "development mode: a development root store was found outside development mode and could not be \
                 removed; it is never used outside development"
            ),
        }
    }

    fn root_slot(&self) -> MutexGuard<'_, RootSlot> {
        // the slot is replaced whole, never left half-written, so a poisoned lock still holds a real slot
        self.root.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records a root that is now held (created or reloaded), logging its trust domain and fingerprint: the status of
    /// the root, since the SEAM-17 §3.18.3 view has no field for it.
    fn hold_root(&self, root: DevRoot, how: &'static str) {
        tracing::info!(
            f.trust_domain = root.trust_domain(),
            f.root_sha256 = root.fingerprint_hex().as_str(),
            f.root_not_after = root.not_after(),
            f.how = how,
            "development mode: development root held (SEAM-13 OD-ID-17)"
        );
        let identity = self.issue_agent_identity(&root, how);
        *self.root_slot() = RootSlot::Ready(Arc::new(root));
        *self.agent_slot() = identity;
    }

    fn agent_slot(&self) -> MutexGuard<'_, Option<Arc<AgentIdentity>>> {
        // replaced whole, like the root's slot
        self.agent.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The card agent's `agent` leaf at mode entry (WP-D3-17, XO ruling (i)), from the root just held. A failure is
    /// logged and leaves no identity: [`DevMode::agent_identity`] then refuses, and the root stays usable.
    fn issue_agent_identity(
        &self,
        root: &DevRoot,
        how: &'static str,
    ) -> Option<Arc<AgentIdentity>> {
        let issued = NodeId::from_bytes(self.node)
            .map_err(|_| DevRootError::Corrupt("node id"))
            .and_then(|node| root.issue_agent_identity(&node, IssueTime(self.now_s())));
        match issued {
            Ok(a) => {
                tracing::info!(
                    f.leaf_sha256 = a.fingerprint_hex().as_str(),
                    f.uri = a.leaf().uri.as_str(),
                    f.not_after = a.leaf().not_after,
                    f.how = how,
                    "development mode: agent identity issued from the development root (SEAM-13 OD-ID-17)"
                );
                Some(Arc::new(a))
            }
            Err(e) => {
                tracing::warn!(
                    f.how = how,
                    error = %e,
                    "development mode: the agent identity could not be issued; service admission requests are refused \
                     until the next entry or restart"
                );
                None
            }
        }
    }

    /// Records a root fault in `Development`: logged, issuance refused, the node stays in `Development`.
    fn fault_root(&self, e: &DevRootError, how: &'static str) {
        let fault = RootFault::of(e);
        tracing::warn!(
            f.how = how,
            f.fault = ?fault,
            error = %e,
            "development mode: no usable development root; the node stays in development and issuance is refused \
             until the next entry"
        );
        *self.root_slot() = RootSlot::Faulted(fault);
        *self.agent_slot() = None;
    }

    /// An agent starting in `Development` reloads the root of the current entry from its store.
    fn reload_root(&self) {
        match DevRoot::load(&self.dev_identity) {
            Ok(r) => self.hold_root(r, "reloaded"),
            Err(e) => self.fault_root(&e, "reload"),
        }
    }

    /// The development root that issues `dev-*` leaves, or why issuance is refused: the one gate a later issuing route
    /// or channel verb must pass (SEAM-13 OD-ID-17). The caller holds no lock of this state machine; this takes the
    /// state's read lock, then the root's, as every other path does (module doc, "Lock order").
    ///
    /// # Errors
    /// [`RootRefusal::NotInDevelopment`] outside `Development`; [`RootRefusal::Fault`] when the root is missing or
    /// damaged.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "S1.8 task 5: no DEV-0 route or CLI issues dev leaves; the issuing API is exercised by tests"
        )
    )]
    pub(crate) fn dev_root(&self) -> Result<Arc<DevRoot>, RootRefusal> {
        let state = self.read();
        // SEAM-13 INV-ID-17: a dev-* leaf is issued only in Development, never in a production or transitional state
        if state.mode != NodeMode::Development {
            return Err(RootRefusal::NotInDevelopment);
        }
        match &*self.root_slot() {
            RootSlot::Ready(r) => Ok(Arc::clone(r)),
            RootSlot::Faulted(f) => Err(RootRefusal::Fault(*f)),
            RootSlot::Absent => Err(RootRefusal::Fault(RootFault::Missing)),
        }
    }

    /// The card agent's `agent` identity of the current entry (WP-D3-17, XO ruling (i)): the TLS client identity the
    /// development verifier accepts for `RequestServiceAdmission`. Refused exactly as [`DevMode::dev_root`], and with
    /// [`RootFault::Unavailable`] when the root is held but the identity could not be issued.
    ///
    /// # Errors
    /// As [`DevMode::dev_root`].
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "WP-D3-17: the agent's verifier client (RequestServiceAdmission relay) is the next slice"
        )
    )]
    pub(crate) fn agent_identity(&self) -> Result<Arc<AgentIdentity>, RootRefusal> {
        // SEAM-13 INV-ID-17: the agent's dev-* identity exists only in Development, with the root that issued it
        let _root = self.dev_root()?;
        self.agent_slot()
            .clone()
            .ok_or(RootRefusal::Fault(RootFault::Unavailable))
    }

    /// The disable step's effect: the development root's files are unlinked and the directory `fsync`ed (SEAM-13
    /// OD-ID-17 ruling Q1), before `ProductionIneligible`. Idempotent, so a resumed disable runs it again.
    fn destroy_root(&self) -> Result<(), ErrorCode> {
        *self.root_slot() = RootSlot::Absent;
        // the agent identity goes with the root that issued it
        *self.agent_slot() = None;
        match DevRoot::destroy(&self.dev_identity) {
            Ok(removed) => {
                tracing::info!(
                    f.files_removed = removed,
                    "development mode: the development root was destroyed (SEAM-13 OD-ID-17)"
                );
                Ok(())
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "development mode: the development root could not be destroyed; the node stays disabling"
                );
                Err(mgt::MGT_LOCAL_PERSIST_FAILED)
            }
        }
    }

    /// The caller's wall-clock seconds, from the start's wall origin and the monotonic clock (the same source as the
    /// audit stamps; the agent has no SEAM-06 trusted time yet).
    fn now_s(&self) -> u64 {
        let ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.wall_origin_ms.saturating_add(ms) / 1000
    }

    /// Ruling R5: the interrupted disable's sequence, run again by the agent at start (every step is idempotent); the
    /// `ProductionIneligible` record names the `Disabling` record's actor, its audit record the agent.
    fn resume_disable(&self, actor_uid: u32) {
        let mut cell = self.write();
        let peer = Peer {
            uid: actor_uid,
            gid: 0,
            pid: 0,
        };
        match self.finish_disable(&mut cell, peer, true) {
            Ok(s) => tracing::info!(
                f.development_epoch = s.epoch.get(),
                "development mode: the interrupted disable resumed at start and reached production_ineligible"
            ),
            Err(e) => tracing::warn!(
                f.development_epoch = cell.epoch.get(),
                error = ?e,
                "development mode: the interrupted disable did not complete at start; the node stays disabling \
                 (production policy, enable refused)"
            ),
        }
    }

    /// One step of the disable sequence ([`DISABLE_STEPS`]): its effect, or the build fact that makes it a no-op.
    ///
    /// # Errors
    /// The code a failed effect renders; the node then stays in `Disabling`. In this build only the destruction of the
    /// development root can fail (`MGT_LOCAL_PERSIST_FAILED`); the next PRs' effects, fencing and the debugger stop,
    /// can too.
    fn disable_step(&self, step: &str, effect: &str) -> Result<(), ErrorCode> {
        tracing::info!(
            f.step = step,
            f.effect = effect,
            "development mode: disable sequence step"
        );
        match step {
            "revoke_development_capabilities" => self.destroy_root(),
            _ => Ok(()),
        }
    }

    /// The disable sequence after `Disabling` is durable (module doc, "Disable"): every step in order, then the
    /// `ProductionIneligible` record at the `Disabling` record's epoch, its floor advance and its `dev.mode.ineligible`
    /// record in one batch. On any failure `cell` stays `Disabling`.
    fn finish_disable(
        &self,
        cell: &mut ModeState,
        peer: Peer,
        by_agent: bool,
    ) -> Result<ModeState, Refused> {
        let before = *cell;
        if before.mode != NodeMode::Disabling {
            return Err(Refused::Code(err::ERR_INTERNAL));
        }
        for (step, effect) in DISABLE_STEPS {
            self.disable_step(step, effect).map_err(Refused::Code)?;
        }
        // SEAM-19 INV-DEP-18: the disable ends production-ineligible at the Disabling record's epoch (ruling R1), never
        // Production; only requalification and a fresh admission leave it (DEV-4)
        let rec = DevelopmentModeRecord {
            mode: NodeMode::ProductionIneligible,
            development_epoch: before.epoch,
            actor_uid: peer.uid,
            actor_tty: None,
        };
        self.persist(cell, before, &rec, DevEvent::Ineligible { by_agent }, peer)
    }

    fn write(&self) -> RwLockWriteGuard<'_, ModeState> {
        // the state is replaced whole, never left half-written, so a poisoned lock still holds a real state
        self.cell.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// The state's read lock: a caller that must see no transition between a check and its append holds it across
    /// both (module doc, "Lock order").
    pub(crate) fn read(&self) -> RwLockReadGuard<'_, ModeState> {
        self.cell.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// The current state.
    pub(crate) fn state(&self) -> ModeState {
        *self.read()
    }

    fn now_ns(&self) -> i64 {
        let ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        crate::mgmt::claim_audit::unix_ns(self.wall_origin_ms.saturating_add(ms)).unwrap_or(0)
    }

    /// The eight checks in one evaluation; `area` is the enable request's disposable data area (`None` for the status
    /// view, where only an enable can decide that check).
    pub(crate) fn evaluate(&self, area: Option<Option<&str>>) -> Vec<Check> {
        // the floors are the agent's one record of a cluster join and of admitted roles; unreadable floors fail closed
        let floors = self.floors.load().ok();
        let unjoined = floors.as_ref().map(|f| f.cluster_id.is_none());
        let no_roles = floors.as_ref().map(|f| f.roles().next().is_none());
        let pass = |live: Option<bool>| Some(live.unwrap_or(false));
        let checks = vec![
            Check {
                check: "dedicated_card",
                passed: Some(self.dedicated_card),
                source: "live: node.toml [development] dedicated_card",
            },
            // build fact: this agent has no cluster association code; the identity floors' cluster_id is the live
            // cross-check
            Check {
                check: "dedicated_target",
                passed: pass(unjoined),
                source: "build: no ClusterAssociation in this agent; live: identity floors cluster_id unset",
            },
            Check {
                check: "no_production_membership",
                passed: pass(unjoined),
                source: "build: no cluster membership in this agent; live: identity floors cluster_id unset",
            },
            // build fact: the agent issues no customer service credential or namespace grant; admitted roles in the
            // floors would mean production service credentials
            Check {
                check: "no_customer_credentials",
                passed: pass(no_roles),
                source: "build: no customer credential or namespace grant in this agent; live: no admitted role \
                         in the identity floors",
            },
            // build fact: the agent links no KMS client and starts no role, so no key lease exists
            Check {
                check: "no_key_leases",
                passed: Some(true),
                source: "build: no KMS client and no role service under this agent",
            },
            // build fact: no role service runs under the agent (the supervisor is a later slice), so there is no
            // production namespace work; package uploads are not namespace work
            Check {
                check: "no_active_work",
                passed: Some(true),
                source: "build: no role service under this agent",
            },
            // build fact: the agent attaches no pool; the request must assign the disposable data area
            Check {
                check: "no_attached_customer_data",
                passed: area.map(|a| a.is_some_and(printable)),
                source: "build: no pool attachment in this agent; request: disposable_data_area assigned",
            },
            // build fact: no role runs, so no registered buffer is outstanding and no role is FencePending
            Check {
                check: "no_unsafe_dma",
                passed: Some(true),
                source: "build: no role service and no registered memory under this agent",
            },
        ];
        // per SEAM-17 §3.18.2, every check, once, in the table's order
        debug_assert!(checks.iter().map(|c| c.check).eq(CHECKS));
        checks
    }

    /// Writes `peer`'s refusal record through the audit-only door, stamped with `state`. A refusal whose record the
    /// journal refuses (`AuditReserveFull` at `recovery-floor`, read-only) is still the same refusal: never a 2xx and
    /// never a state change; the failure is logged.
    fn audit_refusal(&self, peer: Peer, action: u32, reason: ErrorCode, state: ModeState) {
        let name = nv_stx_errors::registry::lookup(reason).map_or("", |e| e.name());
        let development = (state.mode == NodeMode::Development).then_some(state.epoch);
        let ev = match audit::decoded(
            self.node,
            self.now_ns(),
            peer,
            DevEvent::Refused {
                action,
                reason: name,
                development,
            },
        ) {
            Ok(ev) => ev,
            Err(e) => {
                tracing::warn!(f.uid = peer.uid, error = %e, "development mode: no dev.mode.refused record");
                return;
            }
        };
        let written = match self.journal.lock() {
            Ok(mut j) => j.append_audit_event(&ev).map(|_| ()),
            Err(_) => Err(crate::journal::store::PersistError::Locked),
        };
        if let Err(e) = written {
            tracing::warn!(
                f.uid = peer.uid,
                f.action = action,
                error = %e,
                "development mode: the dev.mode.refused record was not written; the refusal stands"
            );
        }
    }

    /// The refusal of a non-root peer on `agent.admin.local` (before its body), audited (SEAM-19 INV-DEP-15).
    pub(crate) fn refuse_peer(&self, peer: Peer, action: u32) {
        let state = self.read();
        self.audit_refusal(peer, action, mgt::MGT_LOCAL_ONLY_OPERATION, *state);
    }

    /// The refusal of a development route (`action` 5 or 6) asked for on `agent.mgmt` by the verified session
    /// `session_id` of `principal` (WP-D1-04 task 6): the routes are `LocalOnly`, so the caller gets the concealed
    /// not_found, and the attempt is audited `dev.mode.refused` (`Denied`, `MGT_LOCAL_ONLY_OPERATION`, actor the
    /// principal, stamped with the mode in force) through the audit-only door. Returns whether the record was written;
    /// one that was not is logged, and the refusal stands. Blocking: one `fdatasync`.
    pub(crate) fn refuse_session(
        &self,
        principal: [u8; 16],
        session_id: [u8; 16],
        action: u32,
    ) -> bool {
        let state = *self.read();
        let development = (state.mode == NodeMode::Development).then_some(state.epoch);
        let name =
            nv_stx_errors::registry::lookup(mgt::MGT_LOCAL_ONLY_OPERATION).map_or("", |e| e.name());
        let written = audit::decoded_by_session(
            self.node,
            self.now_ns(),
            principal,
            session_id,
            DevEvent::Refused {
                action,
                reason: name,
                development,
            },
        )
        .map_err(|e| e.to_string())
        .and_then(|ev| match self.journal.lock() {
            Ok(mut j) => j
                .append_audit_event(&ev)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Err(_) => Err(crate::journal::store::PersistError::Locked.to_string()),
        });
        if let Err(e) = &written {
            tracing::warn!(
                f.action = action,
                error = %e,
                "agent.mgmt: the dev.mode.refused record of a development route was not written; the refusal stands"
            );
        }
        written.is_ok()
    }

    fn refuse(&self, peer: Peer, action: u32, state: ModeState, why: Refused) -> Refused {
        let code = match &why {
            Refused::Entry { .. } => mgt::MGT_MODE_ENTRY_REJECTED,
            Refused::NotInDevelopment => mgt::MGT_DEV_MODE_REQUIRED,
            Refused::Code(c) | Refused::Field { code: c, .. } => *c,
        };
        self.audit_refusal(peer, action, code, state);
        why
    }

    /// The transition record `rec` with its audit `event`, persisted in one batch; on success the state becomes
    /// `after`, on failure it is `before` again.
    fn persist(
        &self,
        cell: &mut ModeState,
        before: ModeState,
        rec: &DevelopmentModeRecord,
        event: DevEvent<'_>,
        peer: Peer,
    ) -> Result<ModeState, Refused> {
        let audit = match audit::record(self.node, self.now_ns(), peer, event) {
            Ok(r) => r,
            Err(e) => {
                *cell = before;
                tracing::warn!(error = %e, "development mode: no audit record; nothing written");
                return Err(Refused::Code(err::ERR_INTERNAL));
            }
        };
        // per SEAM-19 §3.21, the floor advance, the 0x8050 record and the audit record are one batch, one fdatasync
        match self.floors.advance_mode(rec, &[audit]) {
            Ok(_) => {
                *cell = ModeState {
                    mode: rec.mode,
                    epoch: rec.development_epoch,
                };
                Ok(*cell)
            }
            Err(e) => {
                *cell = before;
                let code = write_code(&e);
                tracing::warn!(
                    f.mode = rec.mode.as_str(),
                    f.development_epoch = rec.development_epoch.get(),
                    error = ?e,
                    "development mode: the transition was not persisted; the state is unchanged"
                );
                Err(Refused::Code(code))
            }
        }
    }

    /// `development enable` from `peer` (uid 0; the listener refused every other uid first): module doc, "Enable".
    ///
    /// # Errors
    /// [`Refused`]: a state the transition does not leave from, failed preconditions, or the persistence failure.
    pub(crate) fn enable(&self, peer: Peer, req: &EnableRequest) -> Result<ModeState, Refused> {
        let mut cell = self.write();
        let before = *cell;
        if !matches!(
            before.mode,
            NodeMode::Production | NodeMode::ProductionIneligible
        ) {
            let why = Refused::Entry {
                reasons: vec![TRANSITION_NOT_ALLOWED],
                mode: before.mode,
            };
            return Err(self.refuse(peer, ACTION_ENABLE, before, why));
        }
        // SEAM-19 INV-DEP-16: every precondition in one evaluation, under the write lock; a refusal changes nothing
        let failed: Vec<&'static str> = self
            .evaluate(Some(req.disposable_data_area.as_deref()))
            .into_iter()
            .filter(|c| c.passed != Some(true))
            .map(|c| c.check)
            .collect();
        if !failed.is_empty() {
            let why = Refused::Entry {
                reasons: failed,
                mode: before.mode,
            };
            return Err(self.refuse(peer, ACTION_ENABLE, before, why));
        }
        let Some(next) = before
            .epoch
            .get()
            .checked_add(1)
            .and_then(DevelopmentEpoch::new)
        else {
            return Err(Refused::Code(err::ERR_INTERNAL));
        };
        // SEAM-19 INV-DEP-17: production admission and key release are denied first (EnteringDevelopment), then the
        // transition and the fresh epoch are persisted, and only then is unsigned code accepted (Development)
        *cell = ModeState {
            mode: NodeMode::EnteringDevelopment,
            epoch: before.epoch,
        };
        let rec = DevelopmentModeRecord {
            mode: NodeMode::Development,
            development_epoch: next,
            actor_uid: peer.uid,
            actor_tty: None,
        };
        let after = self.persist(
            &mut cell,
            before,
            &rec,
            DevEvent::Enabled { epoch: next },
            peer,
        )?;
        // SEAM-13 OD-ID-17: the development root is created only once the epoch + 1 record is durable (ruling Q1); a
        // failure is a root fault in Development, never a rollback of the durable transition
        match DevRoot::create(&self.dev_identity, IssueTime(self.now_s())) {
            Ok(r) => self.hold_root(r, "created"),
            Err(e) => self.fault_root(&e, "create"),
        }
        tracing::info!(
            f.uid = peer.uid,
            f.development_epoch = next.get(),
            f.data_area = req.disposable_data_area.as_deref().unwrap_or(""),
            f.reason = req.reason.as_str(),
            "development mode enabled (local root, agent.admin.local)"
        );
        Ok(after)
    }

    /// `development disable` from `peer` (uid 0): module doc, "Disable". On success the state is `ProductionIneligible`.
    ///
    /// # Errors
    /// [`Refused::NotInDevelopment`] outside `Development`; the persistence failure of either batch (after the first
    /// is durable, a failure leaves the node in `Disabling`, which a restart resumes).
    pub(crate) fn disable(&self, peer: Peer, reason: &str) -> Result<ModeState, Refused> {
        let mut cell = self.write();
        let before = *cell;
        if before.mode != NodeMode::Development {
            return Err(self.refuse(peer, ACTION_DISABLE, before, Refused::NotInDevelopment));
        }
        let Some(next) = before
            .epoch
            .get()
            .checked_add(1)
            .and_then(DevelopmentEpoch::new)
        else {
            return Err(Refused::Code(err::ERR_INTERNAL));
        };
        // SEAM-19 INV-DEP-18: Disabling with epoch + 1 is persisted first, before any step of the sequence
        let rec = DevelopmentModeRecord {
            mode: NodeMode::Disabling,
            development_epoch: next,
            actor_uid: peer.uid,
            actor_tty: None,
        };
        self.persist(&mut cell, before, &rec, DevEvent::Disabled, peer)?;
        tracing::info!(
            f.uid = peer.uid,
            f.development_epoch = next.get(),
            f.reason = reason,
            "development mode disabling (local root, agent.admin.local)"
        );
        // ruling R5: the sequence runs in this request, right after the Disabling batch is durable
        let after = self
            .finish_disable(&mut cell, peer, false)
            .inspect_err(|e| {
                tracing::warn!(
                    f.development_epoch = next.get(),
                    error = ?e,
                    "development mode: the disable sequence did not complete; the node stays disabling and a restart \
                     resumes it"
                );
            })?;
        tracing::info!(
            f.development_epoch = next.get(),
            "development mode: production_ineligible (requalification pending)"
        );
        Ok(after)
    }

    /// `development grant create` from `peer` (uid 0; the listener refused every other uid and every request outside the
    /// initial pid namespace first): one `0x0051 DevelopmentGrant` naming the target's build, pid and current start
    /// time, the capabilities and the lifetime, bound to the current epoch, the boot and CLOCK_BOOTTIME (per SEAM-17
    /// §3.18.4, attaching, pausing or changing a process requires its specific grant; XO ruling (A)).
    ///
    /// Under the state's write lock, so the epoch the grant binds is the one the `Development` check read and no
    /// transition lands in between (nv-stx-59's condition 2): refused outside `Development`; the target's start time,
    /// the boot_id and the clock are read, and any that cannot be read refuses; a fresh `DebugGrantId` from the OS
    /// CSPRNG; then ONE `LocalOnly` batch, the `0x0051` record and its `dev.grant.create` audit record, acknowledged
    /// after its `fdatasync`. It never touches the mode, the floors or the development root. Every refusal before the
    /// batch writes only its `dev.mode.refused` record (`action` 1 `unrouted`).
    ///
    /// # Errors
    /// [`Refused::NotInDevelopment`]; [`Refused::Field`] `MGT_FIELD_INVALID` `pid` when its start time cannot be read;
    /// [`Refused::Code`] `ERR_INTERNAL` for an unreadable boot_id or clock, a failed draw or record; the batch's
    /// persistence code, as an enable's.
    pub(crate) fn create_grant(
        &self,
        peer: Peer,
        req: &GrantRequest,
    ) -> Result<GrantView, Refused> {
        self.create_grant_on(peer, req, &ProcHost)
    }

    /// [`DevMode::create_grant`] over `host`.
    pub(crate) fn create_grant_on(
        &self,
        peer: Peer,
        req: &GrantRequest,
        host: &dyn GrantHost,
    ) -> Result<GrantView, Refused> {
        // nv-stx-59's condition 2: the Development check and the epoch bound into the grant come from one ModeState,
        // read under the write lock held until the batch is durable
        let cell = self.write();
        let state = *cell;
        if state.mode != NodeMode::Development {
            return Err(self.refuse(peer, ACTION_GRANT, state, Refused::NotInDevelopment));
        }
        let internal = |why: &'static str| {
            tracing::warn!(
                f.uid = peer.uid,
                f.pid = req.pid,
                f.why = why,
                "development grant: refused"
            );
            Refused::Code(err::ERR_INTERNAL)
        };
        // nv-stx-59's condition 3: a pid whose instance cannot be read is never trusted
        let start_time_ticks = match host.start_time_ticks(req.pid) {
            Ok(t) => t,
            Err(f) => {
                tracing::info!(
                    f.uid = peer.uid,
                    f.pid = req.pid,
                    f.why = f.reason(),
                    "development grant: refused"
                );
                let why = Refused::Field {
                    code: mgt::MGT_FIELD_INVALID,
                    field: "pid",
                    reason: f.reason(),
                };
                return Err(self.refuse(peer, ACTION_GRANT, state, why));
            }
        };
        let Some(boot_id) = host.boot_id() else {
            let why = internal("the kernel's boot_id cannot be read");
            return Err(self.refuse(peer, ACTION_GRANT, state, why));
        };
        let Some(issued_boottime_ms) = host.boottime_ms() else {
            let why = internal("CLOCK_BOOTTIME cannot be read");
            return Err(self.refuse(peer, ACTION_GRANT, state, why));
        };
        let Ok(grant_id) = DebugGrantId::generate(&mut OsEntropy(SystemRandom::new())) else {
            let why = internal("no grant ID from the CSPRNG");
            return Err(self.refuse(peer, ACTION_GRANT, state, why));
        };
        let rec = DevelopmentGrantRecord {
            grant_id,
            development_epoch: state.epoch,
            target_kind: req.target_kind,
            build_digest: req.target_build,
            pid: req.pid,
            start_time_ticks,
            capabilities: req.capabilities.clone(),
            boot_id,
            issued_boottime_ms,
            ttl_ms: req.ttl_ms,
            actor_uid: peer.uid,
        };
        let Ok(payload) = grant_rec::encode(&rec) else {
            let why = internal("the 0x0051 record does not encode");
            return Err(self.refuse(peer, ACTION_GRANT, state, why));
        };
        let event = DevEvent::GrantCreated {
            grant_id: *grant_id.as_bytes(),
            epoch: state.epoch,
        };
        let Ok(audit) = audit::record(self.node, self.now_ns(), peer, event) else {
            let why = internal("no dev.grant.create record");
            return Err(self.refuse(peer, ACTION_GRANT, state, why));
        };
        // nv-stx-59's condition 1: the grant and its audit record are one batch, one fdatasync; never one without the
        // other
        let written = match self.journal.lock() {
            Ok(mut j) => j
                .append_local_only(&[
                    (grant_rec::RECORD_TYPE, grant_rec::PAYLOAD_VERSION, payload),
                    audit,
                ])
                .map_err(|e| e.code(PersistPhase::Append)),
            Err(_) => Err(mgt::MGT_LOCAL_PERSIST_FAILED),
        };
        if let Err(code) = written {
            tracing::warn!(
                f.uid = peer.uid,
                f.development_epoch = state.epoch.get(),
                f.code = nv_stx_errors::registry::lookup(code).map_or("", |e| e.name()),
                "development grant: the batch was not persisted"
            );
            return Err(Refused::Code(code));
        }
        drop(cell);
        let view = GrantView {
            grant_id: grant_id.to_text(),
            development_epoch: state.epoch.get().to_string(),
            target_build: req.target_build.to_string(),
            pid: req.pid,
            capabilities: req.capabilities.iter().map(|c| c.as_str()).collect(),
            ttl_ms: req.ttl_ms,
        };
        tracing::info!(
            f.grant_id = view.grant_id.as_str(),
            f.development_epoch = state.epoch.get(),
            f.target_build = view.target_build.as_str(),
            f.pid = req.pid,
            f.capabilities = ?view.capabilities,
            f.ttl_ms = req.ttl_ms,
            "development grant created (local root, agent.admin.local)"
        );
        Ok(view)
    }

    /// The status view (SEAM-17 §3.18.3 projection, preconditions and history).
    ///
    /// # Errors
    /// `MGT_LOCAL_PERSIST_FAILED` when the journal cannot be read; `ERR_INTERNAL` when its `0x8050` history no longer
    /// reads (the floors latch the same journal).
    pub(crate) fn view(&self) -> Result<DevelopmentModeView, ErrorCode> {
        let state = self.state();
        let records = {
            let j = self
                .journal
                .lock()
                .map_err(|_| mgt::MGT_LOCAL_PERSIST_FAILED)?;
            mode_records(j.frames()).map_err(|_| err::ERR_INTERNAL)?
        };
        let entered = !records.is_empty();
        let tail = records.len().saturating_sub(HISTORY_TAIL);
        let history = records
            .iter()
            .skip(tail)
            .map(|(seq, r)| TransitionRecordView {
                mode: r.mode,
                development_epoch: r.development_epoch.get().to_string(),
                actor_uid: r.actor_uid,
                journal_seq: seq.to_string(),
            })
            .collect();
        // a node in Disabling owes the whole sequence (its steps are not persisted; a restart runs them all again)
        let transition = (state.mode == NodeMode::Disabling).then(|| TransitionView {
            step: NodeMode::Disabling,
            remaining: DISABLE_STEPS.iter().map(|(s, _)| *s).collect(),
        });
        let reentry_requirements = if entered {
            [
                "verified_core_restored",
                "unsigned_artifacts_removed",
                "credentials_rotated",
                "fresh_admission",
            ]
            .into_iter()
            .map(|requirement| ReentryRequirement {
                requirement,
                state: "pending",
            })
            .collect()
        } else {
            Vec::new()
        };
        Ok(DevelopmentModeView {
            mode: state.mode,
            development_epoch: state.epoch.get().to_string(),
            transition,
            // per SEAM-17 §3.18.3, false from the first enable until requalification, which this build never completes
            production_eligible: !entered,
            reentry_requirements,
            verification_policy: match state.admission() {
                AdmissionMode::Development { .. } => "development_unsigned_allowed",
                AdmissionMode::Production => "production_signed",
            },
            active_debug_grants: 0,
            history,
            preconditions: self.evaluate(None),
        })
    }
}
