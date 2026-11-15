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
}

impl UpgradeSources for NoSources {
    fn loaded(&self) -> Loaded {
        Loaded::Unknown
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
/// `committing`): what the readiness driver keeps passing for (S2.3 G1). A record that does not decode is `false`: the
/// pass refuses it too, and the next view's pass logs it.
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
        )
    })
}

/// The records to append now, in order, each with whether it enters `committing` (the gate's start). `Err(())` when a
/// `0x8041` record does not decode (the journal store is read-only by then).
pub(crate) fn due(
    frames: &[Frame],
    s: &dyn UpgradeSources,
    mem: &UpgradeMem,
    now_ms: u64,
    at_start: bool,
) -> Result<Vec<(CoreUpgradeRecord, bool)>, ()> {
    let mut latest: Vec<CoreUpgradeRecord> = Vec::new();
    for f in frames.iter().filter(|f| f.record_type == rec::RECORD_TYPE) {
        let r = rec::decode(&f.payload, f.payload_version).map_err(|_| ())?;
        match latest.iter_mut().find(|l| l.upgrade_id == r.upgrade_id) {
            Some(l) => *l = r,
            None => latest.push(r),
        }
    }
    let mut out = Vec::new();
    for mut r in latest {
        // after start, only the committing gate and the records start deferred move (module doc)
        if !at_start
            && !matches!(
                r.state,
                StateCode::Committing | StateCode::Installing | StateCode::Restarting
            )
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
        let inputs = ReconcileInputs {
            state,
            to: r.to_digest,
            from: r.from_digest,
            loaded: s.loaded(),
            // SEAM-19 INV-DEP-63: an updater whose state cannot be read is never taken as finished
            updater_active: s.updater_active(id).unwrap_or(true),
            reached_installed,
            gate: committing_gate(
                mem.committing.get(id.as_bytes()).copied(),
                now_ms,
                CORE_HEALTH_GATE_S,
                mem.ready,
            ),
        };
        if let Reconciliation::Resolve {
            state,
            dep_code,
            loaded,
            ..
        } = reconcile(&inputs)
        {
            let Some(code) = code_of(state) else {
                continue;
            };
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
    }
    Ok(out)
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
    }
}
