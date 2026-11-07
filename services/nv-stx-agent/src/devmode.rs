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
//! - **Disable** (`Development` only): one batch persists `Disabling` at epoch + 1 first (INV-DEP-18), with its floor
//!   advance and its `dev.mode.disable` record; the state is then `Disabling`. The rest of the §3.21 disable sequence
//!   (fence the roles, stop debugging, revoke development capabilities, mark unsigned installations ineligible,
//!   detach the disposable data, then `ProductionIneligible`) is S1.8 task 7, the next PR: this one never reaches or
//!   claims `ProductionIneligible`. A node in `Disabling` keeps the production verification policy.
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
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Instant;

use nv_stx_config::devmode::NodeMode;
use nv_stx_config::devmode_record::DevelopmentModeRecord;
use nv_stx_errors::{ErrorCode, err, id, mgt};
use nv_stx_identity::floors::{FloorError, FloorStore};
use nv_stx_package::verify::AdmissionMode;
use nv_stx_types::generation::DevelopmentEpoch;
use serde::Serialize;

use crate::bootstrap_store::Journal;
use crate::identity_floors::{JournalFloorStore, ModeWriteError, mode_records, persisted_mode};

pub(crate) use audit::Peer;
use audit::{ACTION_DISABLE, ACTION_ENABLE, DevEvent};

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
    /// Debug grants (none exist in this build).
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
    /// # Errors
    /// The floor reader's refusal of the `0x8050` history (the identity start refuses the same journal first), or
    /// `Unavailable` for a poisoned journal lock.
    pub(crate) fn open(
        floors: JournalFloorStore,
        journal: Arc<Mutex<dyn Journal>>,
        node: [u8; 16],
        dedicated_card: bool,
        wall_origin_ms: u64,
    ) -> Result<Self, FloorError> {
        let (mode, epoch) = {
            let j = journal.lock().map_err(|_| FloorError::Unavailable)?;
            persisted_mode(j.frames())?
        };
        Ok(Self {
            cell: RwLock::new(ModeState { mode, epoch }),
            floors,
            journal,
            node,
            dedicated_card,
            origin: Instant::now(),
            wall_origin_ms,
        })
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
        tracing::info!(
            f.uid = peer.uid,
            f.development_epoch = next.get(),
            f.data_area = req.disposable_data_area.as_deref().unwrap_or(""),
            f.reason = req.reason.as_str(),
            "development mode enabled (local root, agent.admin.local)"
        );
        Ok(after)
    }

    /// `development disable` from `peer` (uid 0): module doc, "Disable".
    ///
    /// # Errors
    /// [`Refused::NotInDevelopment`] outside `Development`; the persistence failure.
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
        // SEAM-19 INV-DEP-18: Disabling with epoch + 1 is persisted first, before any fencing (task 7, the next PR)
        let rec = DevelopmentModeRecord {
            mode: NodeMode::Disabling,
            development_epoch: next,
            actor_uid: peer.uid,
            actor_tty: None,
        };
        let after = self.persist(&mut cell, before, &rec, DevEvent::Disabled, peer)?;
        tracing::info!(
            f.uid = peer.uid,
            f.development_epoch = next.get(),
            f.reason = reason,
            "development mode disabling (local root, agent.admin.local); the disable sequence's revocations are owed"
        );
        Ok(after)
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
        let transition = (state.mode == NodeMode::Disabling).then(|| TransitionView {
            step: NodeMode::Disabling,
            remaining: vec![
                "fence_roles",
                "stop_debug_attachments",
                "revoke_development_capabilities",
                "mark_unsigned_ineligible",
                "detach_disposable_data",
            ],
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
