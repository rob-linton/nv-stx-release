//! Reconciling the `0x8041 CoreUpgrade` records after a restart (SEAM-19 §3.18.2, INV-DEP-63/64; SEAM-17 §3.15
//! "Reconciliation after a restart"; WP-D1-03 T6a). The pure rule is `nv_stx_mgmt_api::upgrade::reconcile`; this module
//! supplies its inputs from the journal, the updater's step journal and the agent's own facts, and returns the records
//! to append. `PackageHost::reconcile_upgrades` applies them at agent start over every record, then (once management
//! is ready, and before each `GET /v1/system/upgrades/{id}`) over `committing` records and the `installing` and
//! `restarting` records start deferred under R2 (#1693 review M1): only a reconciliation at start writes those two
//! states, and they move only once [`UpgradeSources::updater_active`] reads false, so a later pass never fails an
//! upgrade the updater is still running. A record this process planned or started (`planned`, `started`, `draining`)
//! is never reconciled by it (R1 is a restart's rule, never a running upgrade's).
//!
//! - **The boundary.** A `started` or `draining` record whose updater journal shows `installing` passed the unsafe
//!   boundary: its `installing` record is appended first (the updater, not the agent, crossed it), then the rule runs
//!   from `installing`. A `planned` record never reached the updater. An updater journal that cannot be read or trusted
//!   leaves a pre-boundary record undecided (logged): R1 would claim the boundary was never passed.
//! - **Inputs that cannot be read** fail toward "no decision", never toward success: a loaded digest no staged core
//!   maps is `Loaded::Unknown`, and an unknown updater state counts as active (R2 defers). So the product never
//!   completes an upgrade it cannot measure (`upgrade::sources`).
//! - **The `committing` gate** (INV-DEP-64): its start is this process's monotonic time when it appended `committing`
//!   (R3), kept in [`UpgradeMem`] only; a record found in `committing` has none, so its gate is expired.
//!   [`CORE_HEALTH_GATE_S`] is the interim gate.
//! - **Self-settle (R8; q134, XO 22 November 2026: settled by the product, no operator step).** `activation_uncertain`
//!   and `failed_after_boundary` are not settled, and every pass moves them. Their gate is this process's own, opened by
//!   the pass at start ([`UpgradeMem::settling`]) for every record that is in one of the two states after it: L == `to`
//!   with management readiness inside it completes, L == `from` is `reverted_uncommitted` (for the all-zero bootstrap
//!   `from`: L unknown and this process's executable the one the start fingerprinted, `upgrade::fingerprint`, with no
//!   loaded digest), and anything else is a revert ([`Due::revert`]), which `PackageHost` runs or, when `from`'s
//!   artifact is gone, falls back from.

use std::collections::HashMap;

use nv_stx_config::updater_journal::UpdaterProgress;
use nv_stx_config::upgrade_record::{self as rec, CoreUpgradeRecord, StateCode};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::upgrade::{
    CoreUpgradeState, Loaded, ReconcileInputs, Reconciliation, committing_gate, reconcile,
};
use nv_stx_types::id::OperationId;

use super::start::{NoSources, PlanSources};

/// The core's `health_gate_s` (interim: SEAM-19 names no core value; `role_upgrade.health_gate_s`'s default, 120 s).
pub(crate) const CORE_HEALTH_GATE_S: u32 = 120;
/// The upgrade routes' replays kept, newest last (the oldest is forgotten first; a restart forgets them all).
pub(crate) const MAX_REPLAYS: usize = 64;

/// The facts the core upgrade needs: the plan checks' ([`PlanSources`]) and the restart reconciliation's.
pub(crate) trait UpgradeSources: PlanSources + Send + Sync {
    /// L: the running core's artifact digest, as this process measured it at start.
    fn loaded(&self) -> Loaded;
    /// Whether the core updater is still working on upgrade `id` (its step journal unsettled, or
    /// `nv-stx-updater.service` still running); `None` when that cannot be read, which counts as active.
    fn updater_active(&self, id: OperationId) -> Option<bool>;
    /// The updater step journal's progress of `id`; `None` when the journal cannot be read or trusted.
    fn progress(&self, id: OperationId) -> Option<UpdaterProgress>;
    /// The SHA-256 of this process's agent executable, hashed once at agent start (`/proc/self/exe`); `None` when it
    /// could not be hashed. The `0x0044` from fingerprint (XO ruling on #3905's MAJOR), never an artifact digest.
    fn exe_sha256(&self) -> Option<[u8; 32]>;
}

impl UpgradeSources for NoSources {
    fn loaded(&self) -> Loaded {
        Loaded::Unknown
    }
    fn exe_sha256(&self) -> Option<[u8; 32]> {
        None
    }
    fn updater_active(&self, _: OperationId) -> Option<bool> {
        None
    }
    fn progress(&self, id: OperationId) -> Option<UpdaterProgress> {
        super::sources::journal_progress(id, super::updater_journal::read_progress(id))
    }
}

/// One accepted answer of an upgrade route, kept for its `Idempotency-Key` (SEAM-17 INV-MGT-10).
pub(crate) struct Replay {
    /// (principal, key). The digest covers the route and the body, so one key on another route is a reuse.
    pub(crate) key: (String, String),
    pub(crate) digest: [u8; 32],
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
}

/// The core upgrade's process memory besides the replays (which a route holds across its whole answer, so they have
/// their own lock, taken first). Never persisted.
#[derive(Default)]
pub(crate) struct UpgradeMem {
    /// Upgrade ID → the monotonic ms at which this process appended its `committing` record.
    pub(crate) committing: HashMap<[u8; 16], u64>,
    /// Management readiness was reached (the listeners serve).
    pub(crate) ready: bool,
    /// Upgrade ID → (created, updated) wall ms as this process saw them.
    pub(crate) times: HashMap<[u8; 16], (u64, u64)>,
    /// Upgrade ID → the monotonic ms at which this process's start pass moved it out of `committing` into
    /// `activation_uncertain` or `failed_after_boundary`: the self-settle gate's start (R8). A record found already in
    /// those states at the start had its gate in an earlier process, and one that enters them later has none: both are
    /// expired (SEAM-19 INV-DEP-64: the gate is never restarted, so a crash loop before readiness reverts).
    pub(crate) settling: HashMap<[u8; 16], u64>,
}

/// The two states the agent settles by itself (R8; q134, XO 22 Nov: settled by the product, no operator step).
pub(crate) fn self_settles(s: StateCode) -> bool {
    matches!(
        s,
        StateCode::ActivationUncertain | StateCode::FailedAfterBoundary
    )
}

/// The latest state of the self-revert of `of` (R8 (d)), if one was journalled: another upgrade whose first record
/// follows `of`'s latest record in the journal and whose `to_digest` is `of`'s `from_digest`. While `of` is unsettled no
/// other upgrade can start (`start::from_digest`), so only its revert fits. `Err(())` when a record does not decode.
pub(crate) fn revert_of(frames: &[Frame], of: &CoreUpgradeRecord) -> Result<Option<StateCode>, ()> {
    let mut after = false;
    let mut seen: Vec<[u8; 16]> = Vec::new();
    let mut found: Option<([u8; 16], StateCode)> = None;
    for f in frames.iter().filter(|f| f.record_type == rec::RECORD_TYPE) {
        let r = rec::decode(&f.payload, f.payload_version).map_err(|_| ())?;
        let id = *r.upgrade_id.as_bytes();
        if r.upgrade_id == of.upgrade_id {
            // a later record of `of` itself restarts the search (its latest record is the one decided on)
            after = r == *of;
            found = None;
            seen.push(id);
            continue;
        }
        match found {
            Some((fid, _)) if fid == id => found = Some((id, r.state)),
            _ if after && !seen.contains(&id) && r.to_digest == of.from_digest => {
                found = Some((id, r.state));
            }
            _ => {}
        }
        seen.push(id);
    }
    Ok(found.map(|(_, s)| s))
}

/// What a pass decides: the records to append, and the R8 records whose `from_digest` is to be reinstalled.
#[derive(Default)]
pub(crate) struct Due {
    /// The records to append now, in order, each with whether it enters `committing` (the gate's start).
    pub(crate) append: Vec<(CoreUpgradeRecord, bool)>,
    /// R8 (d): the latest record of an upgrade whose `from_digest` the agent reinstalls, with the inputs it was
    /// reconciled from (for `nv_stx_mgmt_api::upgrade::supersede` when the artifact is gone).
    pub(crate) revert: Vec<(CoreUpgradeRecord, ReconcileInputs)>,
    /// The upgrades whose appended record settles an R8 state (completed or reverted_uncommitted): each is journalled
    /// with its `dep.upgrade.settled` audit record in one batch.
    pub(crate) settled: Vec<[u8; 16]>,
}

/// Records that this process saw upgrade `id` written at wall time `now` (`created`: its first record).
pub(crate) fn touch(mem: &mut UpgradeMem, id: &OperationId, now: u64, created: bool) {
    if created {
        mem.times.insert(*id.as_bytes(), (now, now));
    } else {
        mem.times.entry(*id.as_bytes()).or_insert((now, now)).1 = now;
    }
}

/// The SEAM-17 state of a record state.
pub(crate) fn state_of(s: StateCode) -> Option<CoreUpgradeState> {
    CoreUpgradeState::parse(s.name())
}

fn code_of(s: CoreUpgradeState) -> Option<StateCode> {
    StateCode::ALL.into_iter().find(|c| c.name() == s.as_str())
}

/// Whether an upgrade's latest record is one an after-start pass still moves (`installing`, `restarting`,
/// `committing`, and R8's `activation_uncertain` and `failed_after_boundary`): what the readiness driver keeps passing
/// for (S2.3 G1). A record that does not decode is `false`: the pass refuses it too, and the next view's pass logs it.
pub(crate) fn pending(frames: &[Frame]) -> bool {
    let mut latest: HashMap<[u8; 16], StateCode> = HashMap::new();
    for f in frames.iter().filter(|f| f.record_type == rec::RECORD_TYPE) {
        let Ok(r) = rec::decode(&f.payload, f.payload_version) else {
            return false;
        };
        latest.insert(*r.upgrade_id.as_bytes(), r.state);
    }
    latest.values().any(|s| {
        matches!(
            s,
            StateCode::Committing | StateCode::Installing | StateCode::Restarting
        ) || self_settles(*s)
    })
}

/// The records to append now, in order, each with whether it enters `committing` (the gate's start). `Err(())` when a
/// `0x8041` record does not decode (the journal store is read-only by then). [`due_all`] without the reverts.
#[cfg(test)]
pub(crate) fn due(
    frames: &[Frame],
    s: &dyn UpgradeSources,
    mem: &UpgradeMem,
    now_ms: u64,
    at_start: bool,
) -> Result<Vec<(CoreUpgradeRecord, bool)>, ()> {
    due_all(frames, s, mem, now_ms, at_start).map(|d| d.append)
}

/// What a pass decides ([`Due`]). `Err(())` when a `0x8041` record does not decode (the journal store is read-only by
/// then).
pub(crate) fn due_all(
    frames: &[Frame],
    s: &dyn UpgradeSources,
    mem: &UpgradeMem,
    now_ms: u64,
    at_start: bool,
) -> Result<Due, ()> {
    let mut latest: Vec<CoreUpgradeRecord> = Vec::new();
    for f in frames.iter().filter(|f| f.record_type == rec::RECORD_TYPE) {
        let r = rec::decode(&f.payload, f.payload_version).map_err(|_| ())?;
        match latest.iter_mut().find(|l| l.upgrade_id == r.upgrade_id) {
            Some(l) => *l = r,
            None => latest.push(r),
        }
    }
    let mut out = Vec::new();
    let mut revert = Vec::new();
    let mut settled = Vec::new();
    for mut r in latest {
        // after start, only the committing gate, the records start deferred and R8's two states move (module doc)
        if !at_start
            && !matches!(
                r.state,
                StateCode::Committing | StateCode::Installing | StateCode::Restarting
            )
            && !self_settles(r.state)
        {
            continue;
        }
        let id = r.upgrade_id;
        let mut progress = None;
        if matches!(r.state, StateCode::Started | StateCode::Draining) {
            match s.progress(id) {
                // the updater passed the unsafe boundary: the record follows it first
                Some(p) if p.boundary_passed => {
                    r.state = StateCode::Installing;
                    r.dep_code = None;
                    r.loaded_digest_after_restart = None;
                    out.push((r.clone(), false));
                    progress = Some(p);
                }
                Some(p) => progress = Some(p),
                None => {
                    tracing::warn!(f.upgrade_id = %id.to_text(), "core upgrade: whether the boundary was passed is unknown; not reconciled");
                    continue;
                }
            }
        }
        let Some(state) = state_of(r.state) else {
            continue;
        };
        let reached_installed = match state {
            CoreUpgradeState::Installing | CoreUpgradeState::Restarting => progress
                .or_else(|| s.progress(id))
                .is_some_and(|p| p.reached_installed),
            _ => false,
        };
        let loaded = s.loaded();
        let inputs = ReconcileInputs {
            state,
            to: r.to_digest,
            from: r.from_digest,
            loaded,
            // R8 (c) for a bootstrap from (XO ruling on #3905's MAJOR): read only in the two R8 states
            from_fingerprint_matches: self_settles(r.state)
                && super::fingerprint::matches(frames, &r, loaded, s.exe_sha256()),
            // SEAM-19 INV-DEP-63: an updater whose state cannot be read is never taken as finished
            updater_active: s.updater_active(id).unwrap_or(true),
            reached_installed,
            // R8's gate is this process's self-settle gate (UpgradeMem::settling), the others' the committing gate
            gate: committing_gate(
                if self_settles(r.state) {
                    mem.settling.get(id.as_bytes()).copied()
                } else {
                    mem.committing.get(id.as_bytes()).copied()
                },
                now_ms,
                CORE_HEALTH_GATE_S,
                mem.ready,
            ),
        };
        match reconcile(&inputs) {
            Reconciliation::Resolve {
                state,
                dep_code,
                loaded,
                ..
            } => {
                let Some(code) = code_of(state) else {
                    continue;
                };
                if self_settles(r.state) && code.is_settled() {
                    settled.push(*id.as_bytes());
                }
                r.state = code;
                r.dep_code = dep_code.map(str::to_owned);
                r.loaded_digest_after_restart = loaded;
                tracing::info!(
                    f.upgrade_id = %id.to_text(),
                    f.state = state.as_str(),
                    f.dep_code = dep_code.unwrap_or(""),
                    "core upgrade reconciled after a restart"
                );
                out.push((r, state == CoreUpgradeState::Committing));
            }
            // q134 (XO 22 Nov): settled by the product, no operator step
            Reconciliation::Revert => revert.push((r, inputs)),
            Reconciliation::Defer | Reconciliation::NoOp => {}
        }
    }
    Ok(Due {
        append: out,
        revert,
        settled,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // test module; SEAM-01 §3.11
    use super::*;
    use crate::upgrade::start::{Check, PlanInputs};
    use nv_stx_config::upgrade_record::Drain;

    /// A test double: every plan check passes for generations `(core, config)`, the restart facts are given.
    pub(crate) struct Facts {
        pub(crate) core: u64,
        pub(crate) config: u64,
        pub(crate) loaded: Loaded,
        pub(crate) updater_active: Option<bool>,
        pub(crate) progress: Option<UpdaterProgress>,
        /// This process's executable SHA-256 (the card's `CardSources::exe_sha256`); `None`: not hashable.
        pub(crate) exe_sha256: Option<[u8; 32]>,
    }

    impl PlanSources for Facts {
        fn target_identity(&self, _: &PlanInputs<'_>) -> Check {
            Check::Pass("test double".to_owned())
        }
        fn cpu_bsp_abi(&self, _: &PlanInputs<'_>) -> Check {
            Check::Pass("test double".to_owned())
        }
        fn generations(&self, _: &PlanInputs<'_>) -> Result<(u64, u64), Check> {
            Ok((self.core, self.config))
        }
        fn resources(&self, _: &PlanInputs<'_>) -> Check {
            Check::Pass("test double".to_owned())
        }
        fn drain(&self, _: &PlanInputs<'_>) -> Result<Drain, Check> {
            Ok(Drain::NotRequired)
        }
    }

    impl UpgradeSources for Facts {
        fn loaded(&self) -> Loaded {
            self.loaded
        }
        fn updater_active(&self, _: OperationId) -> Option<bool> {
            self.updater_active
        }
        fn progress(&self, _: OperationId) -> Option<UpdaterProgress> {
            self.progress.clone()
        }
        fn exe_sha256(&self) -> Option<[u8; 32]> {
            self.exe_sha256
        }
    }

    const TO: [u8; 32] = [9; 32];

    fn record(state: StateCode) -> CoreUpgradeRecord {
        CoreUpgradeRecord {
            upgrade_id: "op_01h00000000000000000000002".parse().unwrap(),
            to_digest: TO,
            from_digest: [0; 32],
            expected_core_generation: 0,
            expected_config_generation: 0,
            expected_development_epoch: std::num::NonZeroU64::MIN,
            state,
            dep_code: None,
            drain: Drain::NotRequired,
            checks: std::array::from_fn(|_| rec::PlanCheckRecord {
                result: rec::CheckResult::Pass,
                detail: None,
            }),
            loaded_digest_after_restart: None,
        }
    }

    fn frames(r: &CoreUpgradeRecord) -> Vec<Frame> {
        vec![Frame {
            seq: 1,
            record_type: rec::RECORD_TYPE,
            payload_version: rec::PAYLOAD_VERSION,
            payload: rec::encode(r).unwrap(),
            flags: 0,
        }]
    }

    fn installed() -> UpdaterProgress {
        UpdaterProgress {
            last_step: None,
            boundary_passed: true,
            reached_installed: true,
            failed_code: None,
        }
    }

    fn facts(loaded: Loaded, active: Option<bool>, p: Option<UpdaterProgress>) -> Facts {
        Facts {
            core: 0,
            config: 0,
            loaded,
            updater_active: active,
            progress: p,
            exe_sha256: None,
        }
    }

    /// SEAM-19 §3.18.2 at agent start. PRESERVE: a started upgrade whose updater passed the boundary follows it to
    /// `installing`, then R3 (`committing` with L = to, opening this process's gate), R4 (`failed_after_boundary`) or
    /// R5 (`activation_uncertain`). DENY: an unknown updater state defers (R2), an unreadable updater journal leaves a
    /// started record undecided, the product sources never complete anything, and a found `committing` is expired.
    #[test]
    fn a_restart_reconciles_by_the_loaded_digest_and_never_guesses() {
        let started = frames(&record(StateCode::Started));
        let mem = UpgradeMem::default();
        let states = |out: &[(CoreUpgradeRecord, bool)]| -> Vec<(StateCode, bool)> {
            out.iter().map(|(r, c)| (r.state, *c)).collect()
        };
        let at = |fr: &[Frame], s: &dyn UpgradeSources, m: &UpgradeMem, now: u64| {
            due(fr, s, m, now, true).unwrap()
        };
        let known = |l: [u8; 32]| facts(Loaded::Known(l), Some(false), Some(installed()));
        // R3
        let out = at(&started, &known(TO), &mem, 5);
        assert_eq!(
            states(&out),
            [
                (StateCode::Installing, false),
                (StateCode::Committing, true)
            ]
        );
        assert_eq!(out[1].0.loaded_digest_after_restart, Some(TO));
        // R4
        let out = at(&started, &known([7; 32]), &mem, 5);
        assert_eq!(out[1].0.state, StateCode::FailedAfterBoundary);
        assert_eq!(
            out[1].0.dep_code.as_deref(),
            Some("DEP_LOADED_DIGEST_MISMATCH")
        );
        // R5
        let uncertain = facts(Loaded::Unknown, Some(false), Some(installed()));
        let out = at(&started, &uncertain, &mem, 5);
        assert_eq!(out[1].0.state, StateCode::ActivationUncertain);
        // R2: an updater state that cannot be read defers past the boundary record
        let unread = facts(Loaded::Known(TO), None, Some(installed()));
        assert_eq!(
            states(&at(&started, &unread, &mem, 5)),
            [(StateCode::Installing, false)]
        );
        // an unreadable updater journal: no decision
        let no_journal = facts(Loaded::Known(TO), Some(false), None);
        assert!(at(&started, &no_journal, &mem, 5).is_empty());
        // R1: never past the boundary
        let before = facts(
            Loaded::Known(TO),
            Some(false),
            Some(UpdaterProgress::default()),
        );
        let out = at(&started, &before, &mem, 5);
        assert_eq!(states(&out), [(StateCode::FailedBeforeBoundary, false)]);
        assert_eq!(
            out[0].0.dep_code.as_deref(),
            Some("DEP_UPGRADE_INTERRUPTED")
        );
        // after start, a started record is this process's own: never reconciled (R1 would fail a running upgrade)
        assert!(due(&started, &before, &mem, 5, false).unwrap().is_empty());
        // the product's sources: the boundary record only, never a completion
        assert_eq!(
            states(&at(&started, &NoSourcesWith(installed()), &mem, 5)),
            [(StateCode::Installing, false)]
        );
        // a committing record found at start: its gate is expired (INV-DEP-64)
        let mut c = record(StateCode::Committing);
        c.loaded_digest_after_restart = Some(TO);
        let out = at(&frames(&c), &known(TO), &mem, 5);
        assert_eq!(states(&out), [(StateCode::ActivationUncertain, false)]);
        // this process's committing with readiness inside the gate completes, at a later pass too
        let mut mine = UpgradeMem::default();
        mine.committing.insert(*c.upgrade_id.as_bytes(), 5);
        mine.ready = true;
        let out = due(&frames(&c), &known(TO), &mine, 6, false).unwrap();
        assert_eq!(states(&out), [(StateCode::Completed, false)]);
        assert_eq!(out[0].0.loaded_digest_after_restart, Some(TO));
        // and without readiness yet, it waits
        mine.ready = false;
        assert!(
            due(&frames(&c), &known(TO), &mine, 6, false)
                .unwrap()
                .is_empty()
        );
    }

    /// #1693 review M1: a record start deferred under R2 (the updater still active) is revisited by the later passes
    /// (`PackageHost::upgrade_facts`, before each `GET /v1/system/upgrades/{id}`). DENY: while the updater is active,
    /// or its state cannot be read, the pass appends nothing (a running upgrade is never failed). ALLOW: once it has
    /// settled, the next GET's pass reconciles it by the loaded digest (R3 here, R4 for another digest).
    #[test]
    fn a_record_deferred_at_start_is_reconciled_once_the_updater_settles() {
        let started = frames(&record(StateCode::Started));
        let mem = UpgradeMem::default();
        // at start: the boundary record, then R2 defers
        let active = facts(Loaded::Known(TO), Some(true), Some(installed()));
        let out = due(&started, &active, &mem, 5, true).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0.state, StateCode::Installing);
        let deferred = frames(&out[0].0);
        // DENY: the next GET while the updater is still active, or unreadable
        assert!(due(&deferred, &active, &mem, 6, false).unwrap().is_empty());
        let unread = facts(Loaded::Known(TO), None, Some(installed()));
        assert!(due(&deferred, &unread, &mem, 6, false).unwrap().is_empty());
        // ALLOW: the updater settled; the next GET's pass reconciles it
        let settled = facts(Loaded::Known(TO), Some(false), Some(installed()));
        let out = due(&deferred, &settled, &mem, 7, false).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].0.state, out[0].1), (StateCode::Committing, true));
        let other = facts(Loaded::Known([7; 32]), Some(false), Some(installed()));
        let out = due(&deferred, &other, &mem, 7, false).unwrap();
        assert_eq!(out[0].0.state, StateCode::FailedAfterBoundary);
        // a restarting record deferred at start moves the same way
        let restarting = frames(&record(StateCode::Restarting));
        assert!(
            due(&restarting, &active, &mem, 6, false)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            due(&restarting, &settled, &mem, 7, false).unwrap()[0]
                .0
                .state,
            StateCode::Committing
        );
    }

    /// q134 (XO 22 Nov: settled by the product, no operator step), R8 in `due_all`. ALLOW: with this process's
    /// self-settle gate (its start pass moved the record out of `committing`), L == to and readiness complete it (listed as settled), and L == from
    /// reverts it. DENY: without a gate (a record this process already gave one) L == to is a revert, never a
    /// completion; an unknown L is a revert. `revert_of` finds only a later upgrade to `from`, and follows its state.
    #[test]
    fn r8_records_self_settle_and_a_revert_is_found_once() {
        let mut au = record(StateCode::ActivationUncertain);
        au.from_digest = [5; 32];
        let fr = frames(&au);
        let id = *au.upgrade_id.as_bytes();
        let mut mem = UpgradeMem::default();
        // the gate this process's start pass gave the record it moved out of `committing`
        mem.settling.insert(id, 5);
        let known = |l: [u8; 32]| facts(Loaded::Known(l), Some(false), Some(installed()));
        // (b) pending, then (a) ready
        let d = due_all(&fr, &known(TO), &mem, 6, true).unwrap();
        assert!(d.append.is_empty() && d.revert.is_empty());
        mem.ready = true;
        let d = due_all(&fr, &known(TO), &mem, 7, false).unwrap();
        assert_eq!(d.append[0].0.state, StateCode::Completed);
        assert_eq!(d.settled, [id]);
        // (c)
        let d = due_all(&fr, &known([5; 32]), &mem, 7, false).unwrap();
        assert_eq!(
            (
                d.append[0].0.state,
                d.append[0].0.loaded_digest_after_restart
            ),
            (StateCode::RevertedUncommitted, Some([5; 32]))
        );
        // (d): no gate of this process, or an unknown L
        let d = due_all(&fr, &known(TO), &UpgradeMem::default(), 7, false).unwrap();
        assert!(d.append.is_empty());
        assert_eq!(d.revert.len(), 1);
        let unknown = facts(Loaded::Unknown, Some(false), Some(installed()));
        assert_eq!(
            due_all(&fr, &unknown, &mem, 7, false).unwrap().revert.len(),
            1
        );
        // revert_of: none yet; a later upgrade to from is the revert; one to another digest is not
        assert_eq!(revert_of(&fr, &au), Ok(None));
        let mut r = record(StateCode::Started);
        r.upgrade_id = "op_01h00000000000000000000009".parse().unwrap();
        r.to_digest = [5; 32];
        let mut other = r.clone();
        other.upgrade_id = "op_01h00000000000000000000008".parse().unwrap();
        other.to_digest = [6; 32];
        let enc = |r: &CoreUpgradeRecord| frames(r).remove(0);
        let all = [enc(&au), enc(&other), enc(&r)];
        assert_eq!(revert_of(&all, &au), Ok(Some(StateCode::Started)));
        let mut done = r.clone();
        done.state = StateCode::FailedBeforeBoundary;
        done.dep_code = Some("DEP_NOT_READY".to_owned());
        let all = [enc(&au), enc(&r), enc(&done)];
        assert_eq!(
            revert_of(&all, &au),
            Ok(Some(StateCode::FailedBeforeBoundary))
        );
        // a record of the revert's ID from before the upgrade's latest record does not count
        let all = [enc(&r), enc(&au)];
        assert_eq!(revert_of(&all, &au), Ok(None));
    }

    /// The product's sources with a given updater journal (the real one is a fixed path).
    struct NoSourcesWith(UpdaterProgress);
    impl PlanSources for NoSourcesWith {
        fn target_identity(&self, i: &PlanInputs<'_>) -> Check {
            NoSources.target_identity(i)
        }
        fn cpu_bsp_abi(&self, i: &PlanInputs<'_>) -> Check {
            NoSources.cpu_bsp_abi(i)
        }
        fn generations(&self, i: &PlanInputs<'_>) -> Result<(u64, u64), Check> {
            NoSources.generations(i)
        }
        fn resources(&self, i: &PlanInputs<'_>) -> Check {
            NoSources.resources(i)
        }
        fn drain(&self, i: &PlanInputs<'_>) -> Result<Drain, Check> {
            NoSources.drain(i)
        }
    }
    impl UpgradeSources for NoSourcesWith {
        fn loaded(&self) -> Loaded {
            NoSources.loaded()
        }
        fn updater_active(&self, id: OperationId) -> Option<bool> {
            NoSources.updater_active(id)
        }
        fn progress(&self, _: OperationId) -> Option<UpdaterProgress> {
            Some(self.0.clone())
        }
        fn exe_sha256(&self) -> Option<[u8; 32]> {
            NoSources.exe_sha256()
        }
    }
}
