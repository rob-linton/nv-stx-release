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
//!   test job, no development session, `DevBinding` or console channel, no transfer and no attached disposable data or key context, so each of those steps is a logged no-op
//!   naming that build fact; "mark unsigned installations ineligible" is derived, never written (ruling R2,
//!   [`crate::mgmt::package`]). `revoke_development_capabilities` has one real effect, the destruction of the
//!   development root (S1.8 task 5, below). No step claims a revocation that did not happen.
//! - **The development root** (SEAM-13 OD-ID-17 (c); S1.8 task 5, the SEAM-13 owner's rulings Q1-Q5). The card's
//!   `dev-<id>` issuing CA ([`nv_stx_identity::cert::dev_root`]) lives in [`DEV_IDENTITY_DIR`] (0700, files 0600, owner
//!   the agent's uid). It is created in the enable's effects only after the epoch + 1 `0x8050` batch is durable, held
//!   while the node is in `Development`, reloaded from the store by an agent that starts in `Development`, and
//!   destroyed (unlink each file, `rmdir` the store, `fsync` its parent) by the disable step
//!   `revoke_development_capabilities`, before
//!   `ProductionIneligible` is persisted. A root that cannot be created or reloaded in `Development` is a typed fault
//!   ([`RootFault`]): the node stays in `Development` (the mode record is durable and is never rolled back) and
//!   issuance is refused ([`DevMode::dev_root`]) until the next entry creates a new root. The one issuing caller is
//!   `agent.svcadmit.local` ([`crate::service_admission`], WP-D3-17 B3: a supervised unit's leaf, issued on the card,
//!   operator ruling q74 (c)); no route or CLI issues leaves. The status view carries no root field (SEAM-17
//!   §3.18.3 has none), so the trust domain and the root's SHA-256 fingerprint are logged at creation and at reload.
//! - **Lock order.** The state's lock, then the floors' (then the journal). A package verification takes the state's
//!   read lock after its own lock and holds it across its stale-epoch check and its append, so a transition can never
//!   land between the two.
//! - **Armed failpoints** (WP-D1-11): the state holds the card's in-memory failpoint registry
//!   ([`crate::mgmt::console::faults`]). Every durable transition clears it under the write lock, and
//!   `dev.faults.arm` arms only under the read lock after checking `Development` at the request's epoch, so no fault
//!   outlives the mode or epoch it was armed in. The registry's own lock is taken after the state's, and (S2.13) after
//!   the journal's when a `mgt.journal.*` point consults it: it is always the innermost lock, never held while taking
//!   another.
//! - **Change notice** (S2.4, EX-D1-02): every durable transition publishes the new `(NodeMode, DevelopmentEpoch)` on
//!   a watch ([`DevMode::subscribe`]) under the write lock, only after its batch is durable; a failed batch publishes
//!   nothing, and the transient `EnteringDevelopment` is never published. The `nvcc/1` channel session watches it and
//!   reconnects with a fresh HELLO, so the console fences the sessions pinned at the old epoch.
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
// test-clock slice (a): the fifth re-entry requirement's storage operation
pub(crate) mod test_clock;
#[cfg(test)]
pub(crate) mod tests;

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
};
use std::time::Instant;

use nv_stx_config::devmode::{
    FreshAdmission, FrontierInspect, NodeMode, Requalification, RequalificationBaseline,
    RequalificationMissing, TEST_CLOCK_FRONTIERS_DISCARDED, reentry_states,
    requalification_missing, test_clock_frontiers_discarded,
};
use nv_stx_config::devmode_record::DevelopmentModeRecord;
use nv_stx_errors::{ErrorCode, err, id, mgt};
use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::{AgentIdentity, DevRoot, DevRootError};
use nv_stx_identity::floors::{FloorError, FloorStore, IdentityFloors};
use nv_stx_package::verify::AdmissionMode;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::NodeId;
use serde::Serialize;

use crate::bootstrap_store::Journal;
use crate::identity_floors::{JournalFloorStore, ModeWriteError, mode_records, persisted_mode};
use crate::mgmt::console::faults::FaultRegistry;
use crate::supervision_state::Publisher;

pub(crate) use audit::Peer;
use audit::{ACTION_DISABLE, ACTION_ENABLE, ACTION_REQUALIFY, ACTION_ROTATE_MK, DevEvent};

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
    ("stop_debug_attachments", "no-op: no test job in this build"),
    (
        "revoke_development_capabilities",
        "destroys the development root (SEAM-13 OD-ID-17: unlink its files, then fsync the directory); no development \
         session, DevBinding or console channel exists in this build",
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

/// The package host's facts a requalification reads ([`crate::mgmt::package::PackageHost::requalification_facts`]):
/// `None` is unknown, and an unknown fact never passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct PackageFacts {
    /// Staged artifacts whose signature status is not `verified` (development-verified trees still on the card).
    pub(crate) development_artifacts: Option<usize>,
    /// The running core's staged record says `verified` (a core with no staged record does not).
    pub(crate) core_verified: Option<bool>,
    /// Every active installation's artifact's staged record says `verified`.
    pub(crate) providers_verified: Option<bool>,
}

/// Where a requalification's live facts come from, outside the state machine (S5.5, WP-D4-05): the package host and
/// the attester's verified device decision. Set once at start ([`DevMode::set_requalification_facts`]); while unset
/// every fact is unknown, so a requalification fails closed.
pub(crate) trait RequalificationFacts: Send + Sync {
    /// The package host's facts.
    fn packages(&self) -> PackageFacts;
    /// The device decision the attester holds: verified under the trust bundle's member keys (SEAM-13 §3.10 rule 2,
    /// never self-issued) and unexpired, with the key epoch and mode it was issued at.
    fn device_decision(&self) -> Option<Arc<crate::attest::DeviceDecision>>;
}

/// The card's [`RequalificationFacts`]: the package host and the attester, each absent when the card runs without it
/// (every fact it would give is then unknown).
pub(crate) struct LiveFacts {
    /// The package host.
    pub(crate) packages: Option<Arc<crate::mgmt::package::PackageHost>>,
    /// The device attestation loop.
    pub(crate) attester: Option<Arc<crate::attest::Attester>>,
}

impl RequalificationFacts for LiveFacts {
    fn packages(&self) -> PackageFacts {
        self.packages
            .as_ref()
            .map(|p| p.requalification_facts())
            .unwrap_or_default()
    }

    fn device_decision(&self) -> Option<Arc<crate::attest::DeviceDecision>> {
        self.attester.as_ref()?.device_decision()
    }
}

/// The requalification the node could persist now, and why not when it cannot (S5.5): the record built from live
/// facts (never from a request field), the gate's verdict over it, and the checks behind each key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RequalificationNow {
    /// The record, its flags and admission from live facts; key 5.5 the floors' key epoch.
    pub(crate) record: Requalification,
    /// The unmet requirements ([`requalification_missing`]), in key order; empty when the record may be persisted.
    pub(crate) missing: Vec<RequalificationMissing>,
    /// Each requirement with its live answer and source, in key order.
    pub(crate) checks: Vec<Check>,
}

/// The status view's requalification checklist (S5.5): present while the node is `ProductionIneligible`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RequalificationView {
    /// Whether `development requalify` would persist the return to production now.
    pub(crate) complete: bool,
    /// The unmet requirements' names ([`RequalificationMissing::as_str`]), in key order.
    pub(crate) missing: Vec<&'static str>,
    /// Each requirement with its live answer and source.
    pub(crate) checks: Vec<Check>,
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
    /// `met` or `pending`.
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
    /// False from the first enable until requalification completes (SEAM-19 §3.21 gate, `0x8050` v2).
    pub(crate) production_eligible: bool,
    /// What a return to production needs.
    pub(crate) reentry_requirements: Vec<ReentryRequirement>,
    /// The live requalification checklist while `ProductionIneligible` (S5.5); absent in every other state.
    pub(crate) requalification: Option<RequalificationView>,
    /// `production_signed` or `development_unsigned_allowed`.
    pub(crate) verification_policy: &'static str,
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
    /// The armed failpoints (WP-D1-11; per SEAM-17 §3.18.6 "disarmed on … mode change or core restart"): process
    /// memory, so a restart starts empty; every transition clears it under the state's write lock, and
    /// `dev.faults.arm` arms only under the read lock in `Development`. Holds nothing without `dev-failpoints`. Shared
    /// (S2.13) with the host journal's `mgt.journal.*` failpoints in a `dev-failpoints` build.
    faults: Arc<FaultRegistry>,
    /// S2.13 PR-3 (`dev-failpoints` only): the SCC end to nv-stx-storage that storage failpoints are relayed over, set
    /// once at start; every transition (and the attach itself) sends storage a disarm of all its entries.
    #[cfg(feature = "dev-failpoints")]
    storage: std::sync::OnceLock<Arc<dyn crate::mgmt::console::faults::StorageFaults>>,
    /// The requalification's live facts (S5.5), set once at start; unset, a requalification fails closed.
    facts: OnceLock<Arc<dyn RequalificationFacts>>,
    /// Test clock (a): storage's test-clock frontier operation, set once at start; unset, the fifth re-entry
    /// requirement stays pending (fail closed).
    frontiers: OnceLock<Arc<dyn test_clock::FrontierSource>>,
    /// Test clock (c): storage's test-clock script operation, set once at start; unset, a development session's script
    /// set or read is refused and a requalification is refused naming `test_clock_frontiers_discarded` (fail closed).
    scripts: OnceLock<Arc<dyn test_clock::ScriptSink>>,
    /// Test clock (a2): whether this node holds the storage role (the agent's start decision), set once at start;
    /// unset reads as a storage role, so the fifth requirement is always asked through storage (fail closed).
    storage_role: OnceLock<bool>,
    /// The supervision state file's writer (SEAM-19 §3.22, [`crate::supervision_state`]), set once by the service
    /// before `READY=1`; every durable transition after that rewrites the file under the write lock.
    publisher: OnceLock<Publisher>,
    /// S2.4 (EX-D1-02): the state as the last durable transition left it (module doc, "Change notice"). A watch keeps
    /// only the latest value, so transitions faster than a reader coalesce.
    changed: tokio::sync::watch::Sender<ModeState>,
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
        ModeWriteError::Record
        | ModeWriteError::Requalification(_)
        | ModeWriteError::Rotation(_) => err::ERR_INTERNAL,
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
            faults: Arc::default(),
            #[cfg(feature = "dev-failpoints")]
            storage: std::sync::OnceLock::new(),
            facts: OnceLock::new(),
            frontiers: OnceLock::new(),
            scripts: OnceLock::new(),
            storage_role: OnceLock::new(),
            publisher: OnceLock::new(),
            changed: tokio::sync::watch::Sender::new(ModeState { mode, epoch }),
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
    /// audit stamps; the agent has no SEAM-06 trusted time yet). The root is created on it, so the local leaf issuance
    /// of `agent.svcadmit.local` (WP-D3-17 B3) issues on it too.
    pub(crate) fn now_s(&self) -> u64 {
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
    /// development root can fail (`MGT_LOCAL_PERSIST_FAILED`); the next PRs' effects, fencing for one, can too.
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
            requalification: None,
        };
        self.persist(cell, before, &rec, DevEvent::Ineligible { by_agent }, peer)
    }

    fn write(&self) -> RwLockWriteGuard<'_, ModeState> {
        // the state is replaced whole, never left half-written, so a poisoned lock still holds a real state
        self.cell.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a transition would have to wait for a reader now (tests: a path holding the read lock blocks one).
    #[cfg(test)]
    pub(crate) fn transition_blocked(&self) -> bool {
        self.cell.try_write().is_err()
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

    /// S2.4 (EX-D1-02): a receiver of the state each durable transition leaves (module doc, "Change notice"); its
    /// current value counts as seen.
    pub(crate) fn subscribe(&self) -> tokio::sync::watch::Receiver<ModeState> {
        self.changed.subscribe()
    }

    /// Sets the supervision state file's writer (the first call wins) and writes the current state under the write
    /// lock, so no transition lands between the read and the write (SEAM-19 §3.22; [`crate::supervision_state`]).
    pub(crate) fn publish_supervision_state(&self, p: Publisher, when: &str) {
        let cell = self.write();
        let p = self.publisher.get_or_init(|| p);
        p.publish_logged(*cell, when);
    }

    /// The node's current identity floors, through the floor store's own `load` (its sync and checks; no other read),
    /// for `GET /v1/recovery/evidence`. Takes the floor store's locks only, never the state's.
    ///
    /// # Errors
    /// The floor store's refusal (not activated, latched, unavailable).
    pub(crate) fn floors(&self) -> Result<nv_stx_identity::floors::IdentityFloors, FloorError> {
        self.floors.load()
    }

    /// Refolds the floor store after an in-place journal rebuild (`POST /v1/recovery/journal/rebuild`), as a restart
    /// would ([`JournalFloorStore::refold_after_rebuild`]). Takes the floor store's locks only, never the state's.
    ///
    /// # Errors
    /// The floor store's refusal (a poisoned lock).
    pub(crate) fn refold_floors_after_rebuild(&self) -> Result<(), FloorError> {
        self.floors.refold_after_rebuild()
    }

    /// The armed failpoints (WP-D1-11): `dev.faults.arm` arms into it holding [`Self::read`].
    #[cfg(any(test, feature = "dev-failpoints"))]
    pub(crate) fn faults(&self) -> &FaultRegistry {
        &self.faults
    }

    /// The same registry, shared with the host journal's `mgt.journal.*` points (S2.13: the agent hands it to its
    /// [`crate::journal::store::Store`] at start). Only in a `dev-failpoints` build.
    #[cfg(feature = "dev-failpoints")]
    pub(crate) fn faults_handle(&self) -> Arc<FaultRegistry> {
        Arc::clone(&self.faults)
    }

    /// Drops the failpoints the development session `dev_session` armed (`dev.workspace.reset|reseed`, which calls
    /// it holding [`Self::read`]); the number dropped (always 0 without `dev-failpoints`).
    pub(crate) fn clear_session_faults(&self, dev_session: [u8; 16]) -> usize {
        self.faults.clear_session(dev_session)
    }

    /// The live failpoints the development session `dev_session` armed, at `now`, ascending by seq
    /// (`dev.bundles.capture`, which calls it holding [`Self::read`]); always empty without `dev-failpoints`.
    pub(crate) fn session_faults(
        &self,
        dev_session: [u8; 16],
        now: tokio::time::Instant,
    ) -> Vec<nv_stx_console_proto::envelope::DevBundleFault> {
        self.faults.session_armed(dev_session, now)
    }

    /// Per SEAM-17 §3.18.6: a mode transition disarms every armed failpoint. Called under the write lock once the
    /// transition's batch is durable.
    fn disarm_faults(&self, to: ModeState) {
        let n = self.faults.clear();
        if n > 0 {
            tracing::info!(
                f.mode = to.mode.as_str(),
                f.development_epoch = to.epoch.get(),
                f.disarmed = n,
                "development mode: armed failpoints disarmed at the transition"
            );
        }
        // S2.13 PR-3 (nv-stx's SEAM-05 §3.29 condition 2): storage's entries go with the card's at every transition; a
        // disable already sent its disarm-all before the commit, so this one normally removes nothing (and records
        // nothing)
        #[cfg(feature = "dev-failpoints")]
        self.clear_storage_faults(
            (to.mode == NodeMode::Development)
                .then(|| std::num::NonZeroU64::new(to.epoch.get()))
                .flatten(),
            "dev.faults.disarm_all.transition",
            if to.mode == NodeMode::Development {
                ACTION_ENABLE
            } else {
                ACTION_DISABLE
            },
        );
    }

    /// The SCC end to nv-stx-storage, once attached (S2.13 PR-3).
    #[cfg(feature = "dev-failpoints")]
    pub(crate) fn storage_faults(
        &self,
    ) -> Option<&Arc<dyn crate::mgmt::console::faults::StorageFaults>> {
        self.storage.get()
    }

    /// Attaches the SCC end to nv-stx-storage (once, at start) and disarms every entry storage still holds from an
    /// earlier agent process, which this one cannot name (S2.13 PR-3; the SEAM-17/18/19 owner's ruling of 13 November
    /// 2026, item 1).
    #[cfg(feature = "dev-failpoints")]
    pub(crate) fn attach_storage_faults(
        &self,
        storage: Arc<dyn crate::mgmt::console::faults::StorageFaults>,
    ) {
        if self.storage.set(storage).is_ok() {
            let cell = self.write();
            let epoch = (cell.mode == NodeMode::Development)
                .then(|| std::num::NonZeroU64::new(cell.epoch.get()))
                .flatten();
            self.clear_storage_faults(
                epoch,
                "dev.faults.disarm_all_at_start",
                crate::mgmt::console_audit::ACTION_DEV_FAULTS_DISARM_ALL_AT_START,
            );
        }
    }

    /// Sends storage a disarm of all its entries (`FaultDisarm` with `all`), when a storage end is attached, under
    /// `development_epoch` (`None` outside `Development`). Best effort, and it never gates the caller: a storage build
    /// without `dev.faults.v1` is sent nothing, and a failure is logged (storage's entries then end at their own expiry,
    /// at most an hour). Allowed in every mode, as it only removes state; when storage removed at least one entry the
    /// card writes one `mgt.dev.fault` disarm-all record of the count, and none for a no-op (the owner's ruling, item 1).
    #[cfg(feature = "dev-failpoints")]
    fn clear_storage_faults(
        &self,
        development_epoch: Option<std::num::NonZeroU64>,
        operation: &'static str,
        event_action: u32,
    ) {
        let Some(s) = self.storage.get() else {
            return;
        };
        let all = nv_stx_mgmt_api::scc::FaultDisarm {
            id: Vec::new(),
            all: true,
            request_id: Vec::new(),
        };
        match s.relay(nv_stx_mgmt_api::scc::FaultRequest::Disarm(all), &mut || {
            true
        }) {
            Ok(r) if r.state == nv_stx_mgmt_api::scc::FaultState::Refused as i32 => {
                tracing::warn!(
                    f.operation = operation,
                    f.code = r.error_code.as_str(),
                    "development mode: nv-stx-storage refused the disarm-all (its entries end at their expiry)"
                );
            }
            Ok(r) => {
                tracing::info!(
                    f.operation = operation,
                    f.cleared = r.cleared,
                    "development mode: nv-stx-storage's failpoints disarmed"
                );
                if r.cleared > 0 {
                    let rec = crate::mgmt::console_audit::StorageFaultRelay::disarm_all(
                        r.cleared,
                        development_epoch,
                        operation,
                        event_action,
                    );
                    // the arms are already gone in storage; a missing record is logged by the door, never retried
                    let _ = self.audit_storage_fault(&rec);
                }
            }
            Err(nv_stx_mgmt_api::scc::FaultRelayError::NotOffered) => {}
            Err(e) => tracing::warn!(
                f.operation = operation,
                error = %e,
                "development mode: nv-stx-storage's failpoints were not disarmed (they end at their expiry)"
            ),
        }
    }

    /// Writes the card's J1 `mgt.dev.fault` record of a storage-fault relay through the audit-only door (S2.13 PR-3;
    /// the SEAM-17/18/19 owner's rulings): whether it was written. For an arm or disarm, no record means no send.
    /// Blocking: one `fdatasync`.
    #[cfg(feature = "dev-failpoints")]
    pub(crate) fn audit_storage_fault(
        &self,
        f: &crate::mgmt::console_audit::StorageFaultRelay,
    ) -> bool {
        let ev = match crate::mgmt::console_audit::storage_fault_decoded(
            self.node,
            self.now_ns(),
            f,
        ) {
            Ok(ev) => ev,
            Err(e) => {
                tracing::warn!(error = %e, "dev.faults: no audit record for the storage relay; nothing sent");
                return false;
            }
        };
        let written = match self.journal.lock() {
            Ok(mut j) => j.append_audit_event(&ev).map(|_| ()),
            Err(_) => Err(crate::journal::store::PersistError::Locked),
        };
        if let Err(e) = written {
            tracing::warn!(error = %e, "dev.faults: the storage relay's audit record was not written; nothing sent");
            return false;
        }
        true
    }

    /// Test clock (c): writes the card's J1 `mgt.devmode.test_clock_script_set` record of a set storage accepted,
    /// through the audit-only door (owner ruling "(C)", 19 November 2026). Blocking: one `fdatasync`. Logs nothing: the
    /// caller clears storage's script on an error and logs once.
    ///
    /// # Errors
    /// Why no record was written (the event did not build, the journal lock is poisoned, or the journal refused it).
    pub(crate) fn audit_test_clock_script_set(
        &self,
        s: &crate::mgmt::console_audit::TestClockScriptSet,
    ) -> Result<(), String> {
        let ev =
            crate::mgmt::console_audit::test_clock_script_set_decoded(self.node, self.now_ns(), s)
                .map_err(|e| e.to_string())?;
        let mut j = self
            .journal
            .lock()
            .map_err(|_| crate::journal::store::PersistError::Locked.to_string())?;
        j.append_audit_event(&ev)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub(crate) fn now_ns(&self) -> i64 {
        crate::mgmt::claim_audit::unix_ns(self.now_ms()).unwrap_or(0)
    }

    /// The caller's wall clock in Unix milliseconds, from the start's wall origin and the monotonic clock (the audit
    /// stamps' source; S2.12's evidence import bounds `original_time` by it).
    pub(crate) fn now_ms(&self) -> u64 {
        let ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.wall_origin_ms.saturating_add(ms)
    }

    /// This node's ID, whose `Node` scope the J1 events carry.
    pub(crate) fn node(&self) -> [u8; 16] {
        self.node
    }

    /// The host journal, for a `LocalOnly` batch of `agent.admin.local` outside the mode transitions (S2.12's evidence
    /// import). Lock order: a caller holding the state's read lock takes this lock after it (module doc).
    pub(crate) fn journal(&self) -> &Arc<Mutex<dyn Journal>> {
        &self.journal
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
            Refused::Code(c) => *c,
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
        // S2.12: the supervision state file is withdrawn before the batch, so a crash between the durable batch and the
        // rewrite never leaves a file naming the state being left ([`crate::supervision_state`], "Withdrawn first")
        if let Some(p) = self.publisher.get() {
            p.withdraw_logged("transition");
        }
        // per SEAM-19 §3.21, the floor advance, the 0x8050 record and the audit record are one batch, one fdatasync
        match self.floors.advance_mode(rec, &[audit]) {
            Ok(_) => {
                *cell = ModeState {
                    mode: rec.mode,
                    epoch: rec.development_epoch,
                };
                // every transition is durable here, under the write lock
                self.disarm_faults(*cell);
                if let Some(p) = self.publisher.get() {
                    p.publish_logged(*cell, "transition");
                }
                // S2.4 (EX-D1-02): the change notice, only now that the batch is durable; an unchanged state wakes no
                // receiver
                let now = *cell;
                self.changed.send_if_modified(|v| {
                    let changed = *v != now;
                    *v = now;
                    changed
                });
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
            requalification: None,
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
        // S2.13 PR-3 (the SEAM-17/18/19 owner's ruling of 13 November 2026, item 1): storage's failpoints are disarmed
        // while the node is still in Development, before the transition is committed; best effort, never a refusal
        #[cfg(feature = "dev-failpoints")]
        self.clear_storage_faults(
            std::num::NonZeroU64::new(before.epoch.get()),
            "dev.faults.disarm_all.disable",
            ACTION_DISABLE,
        );
        // SEAM-19 INV-DEP-18: Disabling with epoch + 1 is persisted first, before any step of the sequence
        let rec = DevelopmentModeRecord {
            mode: NodeMode::Disabling,
            development_epoch: next,
            actor_uid: peer.uid,
            actor_tty: None,
            requalification: None,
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

    /// Sets where a requalification's live facts come from (once, at start, after the attester exists); a second
    /// call is ignored.
    pub(crate) fn set_requalification_facts(&self, facts: Arc<dyn RequalificationFacts>) {
        if self.facts.set(facts).is_err() {
            tracing::warn!(
                "development mode: the requalification facts were already set; the second is ignored"
            );
        }
    }

    /// Test clock (a): sets storage's test-clock frontier operation (once, at start, with the storage SCC); a second
    /// call is ignored. Unset, `test_clock_frontiers_discarded` stays pending and a requalification is refused.
    pub(crate) fn set_test_clock_frontiers(&self, source: Arc<dyn test_clock::FrontierSource>) {
        if self.frontiers.set(source).is_err() {
            tracing::warn!(
                "development mode: the test-clock frontier source was already set; the second is ignored"
            );
        }
    }

    /// Test clock (c): sets storage's test-clock script operation (once, at start, with the storage SCC); a second call
    /// is ignored.
    pub(crate) fn set_test_clock_scripts(&self, sink: Arc<dyn test_clock::ScriptSink>) {
        if self.scripts.set(sink).is_err() {
            tracing::warn!(
                "development mode: the test-clock script sink was already set; the second is ignored"
            );
        }
    }

    /// Test clock (c): storage's test-clock script operation, when set.
    pub(crate) fn test_clock_scripts(&self) -> Option<&dyn test_clock::ScriptSink> {
        self.scripts.get().map(Arc::as_ref)
    }

    /// Test clock (c): production re-entry clears storage's test-clock script ([`test_clock::clear_script`]); true when
    /// cleared or none was held, or on an agent-only card that never launched storage (a2's rule). No answer is false.
    fn clear_test_clock_script(&self) -> bool {
        if self.agent_only_without_storage_launch() {
            return true;
        }
        test_clock::clear_script(self.test_clock_scripts())
    }

    /// Test clock (a2): sets whether this node holds the storage role (once, at start: the storage launcher exists, or
    /// a bed storage token was given); a second call is ignored. Unset reads as a storage role.
    pub(crate) fn set_storage_role(&self, storage_role: bool) {
        if self.storage_role.set(storage_role).is_err() {
            tracing::warn!(
                "development mode: the storage role was already set; the second is ignored"
            );
        }
    }

    /// Test clock (a2), [`test_clock::agent_only_without_storage_launch`]: no storage role and no storage launch record
    /// in the host journal. Takes the journal lock briefly; call it with no state lock held. A poisoned lock is false.
    fn agent_only_without_storage_launch(&self) -> bool {
        let Ok(j) = self.journal.lock() else {
            tracing::warn!(
                "development re-entry: the host journal lock is poisoned; the test-clock frontier is asked through storage"
            );
            return false;
        };
        test_clock::agent_only_without_storage_launch(self.storage_role.get().copied(), &*j)
    }

    /// Test clock (a): the stored frontier as storage's inspect answers it, read only (the view); `None`: no answer.
    /// (a2): an agent-only card that never launched storage reads `Absent` with no storage call.
    fn inspect_frontiers(&self) -> Option<FrontierInspect> {
        if self.agent_only_without_storage_launch() {
            return Some(FrontierInspect::Absent);
        }
        self.frontiers.get().and_then(|s| s.inspect())
    }

    /// Test clock (a): the re-entry's discard, then the read it evaluates ([`test_clock::discard_then_inspect`]).
    /// (a2): an agent-only card that never launched storage reads `Absent` with no storage call.
    fn discard_then_inspect_frontiers(&self) -> Option<FrontierInspect> {
        if self.agent_only_without_storage_launch() {
            return Some(FrontierInspect::Absent);
        }
        test_clock::discard_then_inspect(self.frontiers.get().map(Arc::as_ref))
    }

    /// When the disable that led to `ProductionIneligible` began: the time of the `dev.mode.disable` audit record in
    /// the batch of the last `Disabling` record (agent wall clock, Unix ms). `None` when the journal no longer holds it
    /// (compaction moves audit records to `audit-`).
    fn disabled_at_ms(&self) -> Option<u64> {
        use crate::journal::store::AUDIT_RECORD;
        use nv_stx_telemetry::audit::kinds::DEV_MODE_DISABLE;
        let j = self.journal.lock().ok()?;
        let frames = j.frames();
        let (seq, _) = mode_records(frames)
            .ok()?
            .into_iter()
            .rfind(|(_, r)| r.mode == NodeMode::Disabling)?;
        let next = seq.checked_add(1)?;
        let f = frames
            .iter()
            .find(|f| f.seq == next && f.record_type == AUDIT_RECORD)?;
        let e = nv_stx_telemetry::audit::decode(&f.payload).ok()?;
        (e.event().kind_code == DEV_MODE_DISABLE)
            .then(|| u64::try_from(e.event().occurred_unix_ns / 1_000_000).ok())
            .flatten()
    }

    /// The requalification the node could persist now (S5.5; SEAM-19 §3.21 `Requalification`; CT-DEP-18, CT-ID-20):
    /// every key from live facts, never from a request, so a flag cleared by hand can never complete it.
    /// - 5.1 `dev_artifacts_removed`: no staged artifact that is not signature-verified, and no development root store;
    /// - 5.2 `verified_core_restored`: the running core's staged record says `verified`;
    /// - 5.3 `verified_providers_and_config_restored`: every active installation's artifact does (configuration holds
    ///   no development state: mode is never a configuration key, SEAM-19 INV-DEP-14);
    /// - 5.4 `state_sanitized_or_reprovisioned`: the development root store is gone (no disposable data area is ever
    ///   attached in this build);
    /// - 5.5 `rotated_key_epoch`: the floors' key epoch, which must be above the one in the disable's batch (an MK
    ///   recovery rotation, SEAM-13 §3.5; not in this build, so a real node stays `credentials_rotated: pending`);
    /// - 5.6 `fresh_admission`: the attester's verified, unexpired, production device decision at that key epoch,
    ///   issued after the disable began.
    ///
    /// # Errors
    /// The floors' refusal, rendered as [`write_code`] renders it.
    pub(crate) fn requalification_now(&self) -> Result<RequalificationNow, ErrorCode> {
        self.requalification_from(self.live_facts())
    }

    /// The package host's facts and the attester's device decision, read with no state-machine lock held: the package
    /// host takes its own `inner` before this state's lock (`install_txn`, `mode_now`), so reading it under the write
    /// lock would invert that order (pilot review HIGH).
    fn live_facts(&self) -> (PackageFacts, Option<Arc<crate::attest::DeviceDecision>>) {
        let facts = self.facts.get();
        (
            facts.map(|f| f.packages()).unwrap_or_default(),
            facts.and_then(|f| f.device_decision()),
        )
    }

    /// [`DevMode::requalification_now`] over facts already read ([`DevMode::live_facts`]).
    fn requalification_from(
        &self,
        (packages, decision): (PackageFacts, Option<Arc<crate::attest::DeviceDecision>>),
    ) -> Result<RequalificationNow, ErrorCode> {
        let floors_code = |e: FloorError| write_code(&ModeWriteError::Floors(e));
        let floors = self.floors.load().map_err(floors_code)?;
        let at_disable = self
            .floors
            .last_mode_batch_key_epoch()
            .map_err(floors_code)?;
        let disabled_at = self.disabled_at_ms();
        // L3 of the 1a+1b review: only a root that is not there counts as removed; an unreadable path fails closed
        let no_root = matches!(
            std::fs::symlink_metadata(&self.dev_identity),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        );
        let key_epoch = floors.key_epoch;
        // SEAM-13 INV-ID-19: the admission is the verifier's, for this card at its rotated MK epoch, production
        let fresh_admission = decision
            .as_deref()
            .filter(|d| d.production && d.key_epoch == key_epoch.get())
            .map(|d| FreshAdmission {
                admission_id: d.admission_id,
                issued_at_ms: d.issued_at_ms,
                decision_sha256: sha256(&d.bytes),
            });
        let record = Requalification {
            dev_artifacts_removed: packages.development_artifacts == Some(0) && no_root,
            verified_core_restored: packages.core_verified == Some(true),
            verified_providers_and_config_restored: packages.providers_verified == Some(true),
            state_sanitized_or_reprovisioned: no_root,
            rotated_key_epoch: key_epoch,
            fresh_admission,
        };
        // an unknown baseline (compacted) fails closed: no rotation and no admission can be shown to follow the disable
        let base = RequalificationBaseline {
            key_epoch_at_disable: at_disable.unwrap_or(key_epoch),
            disabled_at_ms: disabled_at.unwrap_or(u64::MAX),
        };
        if at_disable.is_none() || disabled_at.is_none() {
            tracing::warn!(
                f.key_epoch_known = at_disable.is_some(),
                f.disabled_at_known = disabled_at.is_some(),
                "development mode: the disable's baseline is not in the journal; requalification stays refused"
            );
        }
        let missing = requalification_missing(Some(&record), &base);
        let met = |m: &[RequalificationMissing]| Some(!m.iter().any(|x| missing.contains(x)));
        use RequalificationMissing as M;
        let checks = vec![
            Check {
                check: "dev_artifacts_removed",
                passed: met(&[M::DevArtifactsPresent]),
                source: "live: no staged artifact that is not signature-verified; no development root store",
            },
            Check {
                check: "verified_core_restored",
                passed: met(&[M::CoreNotRestored]),
                source: "live: the running core's staged record says verified (a core with no staged record does not)",
            },
            Check {
                check: "verified_providers_and_config_restored",
                passed: met(&[M::ProvidersOrConfigNotRestored]),
                source: "live: every active installation's artifact is signature-verified; build: configuration holds \
                         no development state (SEAM-19 INV-DEP-14)",
            },
            Check {
                check: "state_sanitized_or_reprovisioned",
                passed: met(&[M::StateNotSanitized]),
                source: "live: no development root store; build: no disposable data area is attached",
            },
            Check {
                check: "credentials_rotated",
                passed: met(&[M::CredentialsNotRotated]),
                source: "live: the identity floors' key epoch above the one in the disable's batch (an MK recovery \
                         rotation, SEAM-13 §3.5, not in this build)",
            },
            Check {
                check: "fresh_admission",
                passed: met(&[M::NoFreshAdmission, M::AdmissionNotFresh]),
                source: "live: the attester's verified production device decision at the current key epoch, issued \
                         after the disable began",
            },
        ];
        Ok(RequalificationNow {
            record,
            missing,
            checks,
        })
    }

    /// `development requalify` from `peer` (uid 0; the listener refused every other uid first): the one step
    /// `ProductionIneligible → Production` (SEAM-19 §3.21), at the same epoch, persisted as the `0x8050` v2 record with
    /// the completed requalification, its `0x8013` floor advance and its `dev.mode.requalify` audit record in one batch.
    /// Every requirement is read live under the write lock ([`DevMode::requalification_now`]); a refusal names each
    /// unmet one and changes nothing. Before that (test clock (a), [`test_clock::discard_then_inspect`]) a test-clock
    /// TimeFrontier is discarded through storage and read again; one still stored, or no answer, refuses naming
    /// `test_clock_frontiers_discarded`.
    ///
    /// # Errors
    /// [`Refused::Entry`]: a state other than `ProductionIneligible` ([`TRANSITION_NOT_ALLOWED`]) or the unmet
    /// requirements; [`Refused::Code`] for the floors' or the journal's failure.
    pub(crate) fn requalify(&self, peer: Peer, reason: &str) -> Result<ModeState, Refused> {
        // the package host and attester first, before this state's write lock (lock order: package `inner`, then this
        // state); in ProductionIneligible only signed artifacts can stage meanwhile, so the gap admits nothing unsigned
        let facts = self.live_facts();
        // SEAM-17 INV-MGT-26: (test clock (a), nv-stx3's condition 4) the discard runs before the evaluation, with no
        // state lock held (storage I/O), and only from the one state requalify leaves; in ProductionIneligible no
        // production build writes a test-clock frontier (CP-019 refuses one outside the bed), so the gap admits none
        // SEAM-06 INV-LK-47: (test clock (c), nv-stx3's ruling (ii)) the re-entry also clears storage's test-clock script;
        // no answer to the clear reads as a test-clock state not yet discarded (pending, the same requirement), fail closed
        let frontiers = if self.state().mode == NodeMode::ProductionIneligible {
            self.discard_then_inspect_frontiers()
                .filter(|_| self.clear_test_clock_script())
        } else {
            None
        };
        let mut cell = self.write();
        let before = *cell;
        if before.mode != NodeMode::ProductionIneligible {
            let why = Refused::Entry {
                reasons: vec![TRANSITION_NOT_ALLOWED],
                mode: before.mode,
            };
            return Err(self.refuse(peer, ACTION_REQUALIFY, before, why));
        }
        let now = self.requalification_from(facts).map_err(Refused::Code)?;
        // test clock (a), nv-stx3's conditions 3 and 5: no answer, or a test-clock frontier still stored, is pending
        let discarded = test_clock_frontiers_discarded(frontiers);
        // CT-DEP-18, CT-ID-20: the full record and a verifier admission, or nothing; and (test clock (a)) no test-clock
        // frontier left, named by its SEAM-17 requirement when it is not
        if !now.missing.is_empty() || !discarded {
            let mut reasons: Vec<&'static str> = now.missing.iter().map(|m| m.as_str()).collect();
            if !discarded {
                reasons.push(TEST_CLOCK_FRONTIERS_DISCARDED);
            }
            let why = Refused::Entry {
                reasons,
                mode: before.mode,
            };
            return Err(self.refuse(peer, ACTION_REQUALIFY, before, why));
        }
        let rec = DevelopmentModeRecord {
            mode: NodeMode::Production,
            development_epoch: before.epoch,
            actor_uid: peer.uid,
            actor_tty: None,
            requalification: Some(now.record),
        };
        let after = self.persist(&mut cell, before, &rec, DevEvent::Requalified, peer)?;
        tracing::info!(
            f.uid = peer.uid,
            f.development_epoch = before.epoch.get(),
            f.key_epoch = now.record.rotated_key_epoch.get(),
            f.reason = reason,
            "development mode: requalified, production (local root, agent.admin.local)"
        );
        Ok(after)
    }

    /// `identity rotate-mk` from `peer` (uid 0; the listener refused every other uid first): the `MK` recovery rotation
    /// of SEAM-13 §3.5, the `credentials_rotated` requirement of a requalification. Only from `ProductionIneligible`,
    /// under this state's write lock (no transition runs beside it). The new `MK`'s fingerprint is for the out-of-band
    /// approval at the verifier; the agent must restart before it presents the new key (its TLS identities and the
    /// attester hold the old `MK` certificate until then).
    ///
    /// # Errors
    /// [`Refused`]: a state the rotation does not run from, or the persistence failure.
    pub(crate) fn rotate_mk(&self, peer: Peer, reason: &str) -> Result<IdentityFloors, Refused> {
        let cell = self.write();
        let before = *cell;
        if before.mode != NodeMode::ProductionIneligible {
            let why = Refused::Entry {
                reasons: vec![TRANSITION_NOT_ALLOWED],
                mode: before.mode,
            };
            return Err(self.refuse(peer, ACTION_ROTATE_MK, before, why));
        }
        let audit = audit::record(self.node, self.now_ns(), peer, DevEvent::MkRotated).map_err(|e| {
            tracing::warn!(error = %e, "identity: no audit record for the MK rotation; nothing written");
            Refused::Code(err::ERR_INTERNAL)
        })?;
        let issued_at_ms = self.now_ms();
        // (SEAM-13 §3.3 item 8) The 0x8010 record, the 0x8013 floors at key epoch + 1 and this audit record are one
        // Recovery-class batch; the old MK is destroyed only after it is durable
        let floors = self
            .floors
            .rotate_mk_recovery(issued_at_ms, &[audit])
            .map_err(|e| {
                tracing::warn!(error = ?e, "identity: the MK recovery rotation was not completed");
                Refused::Code(write_code(&e))
            })?;
        drop(cell);
        tracing::warn!(
            f.uid = peer.uid,
            f.key_epoch = floors.key_epoch.get(),
            f.mk_fingerprint = %floors.mk_fingerprint.display(),
            f.reason = reason,
            "identity: MK recovery rotation persisted (local root, agent.admin.local); approve the new fingerprint at \
             the verifier and restart the agent"
        );
        Ok(floors)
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
        // Requalification (SEAM-19 §3.21), through the one pure gate (`nv_stx_config::devmode`). A node back in
        // Production after entering has a persisted v2 record (the fold admits no other way back: follows), so every
        // requirement is met; a ProductionIneligible node shows the live checklist; any other state has no record
        // (CT-DEP-18, CT-ID-20: a flag cleared by hand never reports production-ready).
        let requalification = match state.mode {
            NodeMode::ProductionIneligible => Some(self.requalification_now()?),
            _ => None,
        };
        let missing = match (&requalification, state.mode) {
            (Some(r), _) => r.missing.clone(),
            (None, NodeMode::Production)
                if records
                    .last()
                    .is_some_and(|(_, r)| r.requalification.is_some()) =>
            {
                Vec::new()
            }
            (None, _) => vec![RequalificationMissing::NoRecord],
        };
        let requalified = entered && state.mode == NodeMode::Production && missing.is_empty();
        // test clock (a): the fifth requirement from storage's read-only inspect (the view never discards). A
        // requalified node passed it at its requalify (the transition needs it) and no production build stores a
        // test-clock frontier (CP-019 refuses one outside the bed), so it reads as none without a storage call; a node
        // that never entered owes nothing and asks nothing; (a2) an agent-only card that never launched storage reads
        // none without a storage call too (`inspect_frontiers`)
        let frontiers = if requalified {
            Some(FrontierInspect::Production)
        } else if entered {
            self.inspect_frontiers()
        } else {
            None
        };
        let reentry_requirements = if entered {
            reentry_states(&missing, frontiers)
                .into_iter()
                .map(|(requirement, met)| ReentryRequirement {
                    requirement,
                    state: if met { "met" } else { "pending" },
                })
                .collect()
        } else {
            Vec::new()
        };
        Ok(DevelopmentModeView {
            mode: state.mode,
            development_epoch: state.epoch.get().to_string(),
            transition,
            // per SEAM-17 §3.18.3, false from the first enable until requalification completes
            production_eligible: !entered || requalified,
            reentry_requirements,
            requalification: requalification.map(|r| RequalificationView {
                complete: r.missing.is_empty(),
                missing: r.missing.iter().map(|m| m.as_str()).collect(),
                checks: r.checks,
            }),
            verification_policy: match state.admission() {
                AdmissionMode::Development { .. } => "development_unsigned_allowed",
                AdmissionMode::Production => "production_signed",
            },
            history,
            preconditions: self.evaluate(None),
        })
    }
}

/// SHA-256 of `bytes` (key 5.6.3: the exact verifier decision the requalification rests on).
fn sha256(bytes: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}
