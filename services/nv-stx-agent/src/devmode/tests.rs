//! Unit tests of the development-mode state machine on the real host journal and a real file-backed key store, and
//! the test card the package and admin-socket tests share. Each `dev_card` over a directory an earlier card used, once
//! every handle of that card is dropped, is a restart of the agent.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use nv_stx_config::devmode::NodeMode;
use nv_stx_config::devmode_record::RECORD_TYPE as MODE_RECORD;
use nv_stx_errors::tel;
use nv_stx_identity::floors::{FloorStore, RECORD_TYPE as FLOORS_RECORD};
use nv_stx_identity::keystore::FileKeyStore;
use nv_stx_identity::node::activate;
use nv_stx_journal::frame::Frame;
use nv_stx_package::verify::AdmissionMode;
use nv_stx_telemetry::audit::DecodedAuditEvent;
use nv_stx_telemetry::audit::kinds::{
    DEV_MODE_DISABLE, DEV_MODE_ENABLE, DEV_MODE_INELIGIBLE, DEV_MODE_REFUSED,
};
use nv_stx_types::generation::DevelopmentEpoch;

use super::*;
use crate::identity_floors::Keys;
use crate::journal::store::{AUDIT_RECORD, LocalOnlyMutation, PersistError, Store};

/// The journal's node.
pub(crate) const NODE: [u8; 16] = [9; 16];

pub(crate) struct TmpDir(pub(crate) PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
pub(crate) fn tmp(tag: &str) -> TmpDir {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-devmode-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    TmpDir(p)
}

/// The real store with injected faults: a full audit share (`AuditReserveFull` on every audited batch and on the
/// audit-only door, the refusal the store gives at `recovery-floor`), and one failed write.
pub(crate) struct TestJournal {
    pub(crate) store: Store,
    pub(crate) audit_full: bool,
    pub(crate) fail_next: bool,
    /// `Some(n)`: the next `n` `LocalOnly` batches succeed and the one after fails as an I/O error, writing nothing (a
    /// crash between two transition batches).
    pub(crate) local_only_ok: Option<u32>,
}

impl Journal for TestJournal {
    fn append_batch(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        if std::mem::take(&mut self.fail_next) {
            return Err(PersistError::Io(io::Error::other("injected")));
        }
        if self.audit_full && records.iter().any(|r| r.0 == AUDIT_RECORD) {
            return Err(PersistError::AuditReserveFull);
        }
        self.store.append_batch(records)
    }
    fn frames(&self) -> &[Frame] {
        self.store.frames()
    }
    fn read_only(&self) -> bool {
        self.store.read_only().is_some()
    }
    fn node_id(&self) -> Option<[u8; 16]> {
        Some(self.store.node_id())
    }
    fn state_share(&self) -> Option<(u64, u64)> {
        Journal::state_share(&self.store)
    }
    fn append_audit_event(&mut self, ev: &DecodedAuditEvent) -> Result<u64, PersistError> {
        if self.audit_full {
            return Err(PersistError::AuditReserveFull);
        }
        self.store.append_audit_event(ev)
    }
    fn append_local_only(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        if std::mem::take(&mut self.fail_next) {
            return Err(PersistError::Io(io::Error::other("injected")));
        }
        match self.local_only_ok {
            Some(0) => {
                self.local_only_ok = None;
                return Err(PersistError::Io(io::Error::other("injected crash")));
            }
            Some(n) => self.local_only_ok = Some(n - 1),
            None => {}
        }
        if self.audit_full {
            return Err(PersistError::AuditReserveFull);
        }
        self.store.append::<LocalOnlyMutation>(records)
    }
}

/// One activated card's journal, floors and state machine.
pub(crate) struct DevCard {
    pub(crate) journal: Arc<Mutex<TestJournal>>,
    pub(crate) floors: JournalFloorStore,
    pub(crate) dev: Arc<DevMode>,
}

impl DevCard {
    /// The journal as the agent shares it.
    pub(crate) fn dyn_journal(&self) -> Arc<Mutex<dyn Journal>> {
        self.journal.clone()
    }
    /// The committed frames.
    pub(crate) fn frames(&self) -> Vec<Frame> {
        self.journal.lock().unwrap().store.frames().to_vec()
    }
    /// The decoded J1 audit events in the journal.
    pub(crate) fn audit_kinds(&self) -> Vec<u32> {
        self.frames()
            .iter()
            .filter(|f| f.record_type == AUDIT_RECORD)
            .map(|f| {
                nv_stx_telemetry::audit::decode(&f.payload)
                    .unwrap()
                    .event()
                    .kind_code
            })
            .collect()
    }
    /// The `0x8050` frames.
    pub(crate) fn mode_frames(&self) -> usize {
        self.frames()
            .iter()
            .filter(|f| f.record_type == MODE_RECORD)
            .count()
    }
}

/// The card under `dir` (`journal/`, `keys/`): activated with its first floors at the first call, reopened after.
pub(crate) fn dev_card(dir: &Path, dedicated_card: bool) -> DevCard {
    fs::create_dir_all(dir).unwrap();
    let keys_dir = dir.join("keys");
    let fresh = !keys_dir.exists();
    let fks = Arc::new(if fresh {
        FileKeyStore::create(&keys_dir).unwrap()
    } else {
        FileKeyStore::open(&keys_dir).unwrap()
    });
    let keys: Keys = fks.clone();
    let journal = Arc::new(Mutex::new(TestJournal {
        store: Store::open_settled(&dir.join("journal"), NODE).unwrap(),
        audit_full: false,
        fail_next: false,
        local_only_ok: None,
    }));
    let dynj: Arc<Mutex<dyn Journal>> = journal.clone();
    let floors = JournalFloorStore::open(Arc::clone(&dynj), keys).unwrap();
    if fresh {
        let a = activate(&*fks).unwrap();
        floors.create_initial(&a).unwrap();
    }
    let dev = Arc::new(
        DevMode::open(
            floors.clone(),
            dynj,
            NODE,
            dedicated_card,
            1_793_491_200_000,
        )
        .unwrap(),
    );
    DevCard {
        journal,
        floors,
        dev,
    }
}

pub(crate) const ROOT: Peer = Peer {
    uid: 0,
    gid: 0,
    pid: 4242,
};

pub(crate) fn request(area: Option<&str>) -> EnableRequest {
    EnableRequest {
        disposable_data_area: area.map(str::to_owned),
        reason: "plugin development on the bed".to_owned(),
    }
}

fn epoch(e: u64) -> DevelopmentEpoch {
    DevelopmentEpoch::new(e).unwrap()
}

fn state(mode: NodeMode, e: u64) -> ModeState {
    ModeState {
        mode,
        epoch: epoch(e),
    }
}

/// ALLOW (SEAM-19 §3.21, INV-DEP-17): enable by node-root on a dedicated card enters `Development` at epoch + 1; the
/// floors, the `0x8050` record and the `dev.mode.enable` record are one batch; a restart restores `Development` at
/// the same epoch.
#[test]
fn enable_by_root_enters_development_at_epoch_plus_one_and_survives_a_restart() {
    let d = tmp("enable");
    {
        let c = dev_card(&d.0, true);
        assert_eq!(c.dev.state(), state(NodeMode::Production, 1));
        let before = c.frames().len();
        let after = c.dev.enable(ROOT, &request(Some("nvme1n1p1"))).unwrap();
        assert_eq!(after, state(NodeMode::Development, 2));
        let frames = c.frames();
        let new: Vec<(u16, u64)> = frames[before..]
            .iter()
            .map(|f| (f.record_type, f.seq))
            .collect();
        assert_eq!(
            new.iter().map(|x| x.0).collect::<Vec<_>>(),
            vec![FLOORS_RECORD, MODE_RECORD, AUDIT_RECORD],
            "one batch: the floors, the mode record, the audit record"
        );
        assert_eq!(new[2].1, new[0].1 + 2, "consecutive seqs");
        assert_eq!(c.audit_kinds(), vec![DEV_MODE_ENABLE]);
        let f = c.floors.load().unwrap();
        assert_eq!(
            (f.mode, f.development_epoch),
            (NodeMode::Development, epoch(2))
        );
        assert_eq!(
            c.dev.state().admission(),
            AdmissionMode::Development {
                epoch: NonZeroU64::new(2).unwrap()
            }
        );
    }
    let c = dev_card(&d.0, true);
    assert_eq!(
        c.dev.state(),
        state(NodeMode::Development, 2),
        "a restart restores Development at e + 1"
    );
}

/// DENY (SEAM-19 INV-DEP-16): a card not declared dedicated refuses the enable with `dedicated_card` named, writes
/// only the `dev.mode.refused` record, and changes neither the state nor the floors; a missing data area names
/// `no_attached_customer_data`; both failures together are named together.
#[test]
fn a_failed_precondition_refuses_and_changes_nothing() {
    let d = tmp("not-dedicated");
    let c = dev_card(&d.0, false);
    let floors = c.floors.load().unwrap();
    let r = c.dev.enable(ROOT, &request(Some("nvme1n1p1")));
    assert_eq!(
        r,
        Err(Refused::Entry {
            reasons: vec!["dedicated_card"],
            mode: NodeMode::Production
        })
    );
    assert_eq!(c.dev.state(), state(NodeMode::Production, 1));
    assert_eq!(c.mode_frames(), 0, "no 0x8050");
    assert_eq!(c.floors.load().unwrap(), floors, "no floor advance");
    assert_eq!(c.audit_kinds(), vec![DEV_MODE_REFUSED]);
    assert_eq!(
        c.dev.enable(ROOT, &request(None)),
        Err(Refused::Entry {
            reasons: vec!["dedicated_card", "no_attached_customer_data"],
            mode: NodeMode::Production
        }),
        "one evaluation names every failed check"
    );
    let d = tmp("no-area");
    let c = dev_card(&d.0, true);
    assert_eq!(
        c.dev.enable(ROOT, &request(Some("bad\tarea"))),
        Err(Refused::Entry {
            reasons: vec!["no_attached_customer_data"],
            mode: NodeMode::Production
        })
    );
    assert_eq!(c.mode_frames(), 0);
}

/// DENY: enable leaves only `Production` or `ProductionIneligible`; from `Development` it is refused with
/// `transition_not_allowed` and nothing changes; disable leaves only `Development`.
#[test]
fn transitions_leave_only_their_source_states() {
    let d = tmp("sources");
    let c = dev_card(&d.0, true);
    assert_eq!(
        c.dev.disable(ROOT, "not in development"),
        Err(Refused::NotInDevelopment)
    );
    c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    assert_eq!(
        c.dev.enable(ROOT, &request(Some("area"))),
        Err(Refused::Entry {
            reasons: vec![TRANSITION_NOT_ALLOWED],
            mode: NodeMode::Development
        })
    );
    assert_eq!(c.dev.state(), state(NodeMode::Development, 2));
    assert_eq!(c.mode_frames(), 1);
}

/// The `0x8050` records' `(mode, epoch)`, in journal order.
fn mode_history(c: &DevCard) -> Vec<(NodeMode, u64)> {
    crate::identity_floors::mode_records(&c.frames())
        .unwrap()
        .into_iter()
        .map(|(_, r)| (r.mode, r.development_epoch.get()))
        .collect()
}

/// The decoded J1 audit events of `kind`.
fn audit_events(c: &DevCard, kind: u32) -> Vec<nv_stx_telemetry::audit::proto::AuditEvent> {
    c.frames()
        .iter()
        .filter(|f| f.record_type == AUDIT_RECORD)
        .map(|f| {
            nv_stx_telemetry::audit::decode(&f.payload)
                .unwrap()
                .event()
                .clone()
        })
        .filter(|e| e.kind_code == kind)
        .collect()
}

/// SEAM-19 INV-DEP-18, CT-DEP-18 (unit half; S1.8 task 7, rulings R1, R5, R6): disable persists `Disabling` at
/// epoch + 1 first, then the sequence runs and `ProductionIneligible` is persisted at the same epoch, each batch with
/// its floor advance and its audit record (`dev.mode.disable`, then `dev.mode.ineligible`, action 6, node-root); the
/// production policy is in force; a restart reads `ProductionIneligible`; enable from it works, at epoch + 1 again.
#[test]
fn ct_dep_18_disable_reaches_production_ineligible() {
    let d = tmp("disable");
    {
        let c = dev_card(&d.0, true);
        c.dev.enable(ROOT, &request(Some("area"))).unwrap();
        let before = c.frames().len();
        let after = c.dev.disable(ROOT, "done").unwrap();
        assert_eq!(after, state(NodeMode::ProductionIneligible, 3));
        assert_eq!(c.dev.state().admission(), AdmissionMode::Production);
        // two batches: floors, mode record, audit record, each
        let new: Vec<u16> = c.frames()[before..].iter().map(|f| f.record_type).collect();
        assert_eq!(
            new,
            vec![
                FLOORS_RECORD,
                MODE_RECORD,
                AUDIT_RECORD,
                FLOORS_RECORD,
                MODE_RECORD,
                AUDIT_RECORD
            ]
        );
        assert_eq!(
            mode_history(&c),
            vec![
                (NodeMode::Development, 2),
                (NodeMode::Disabling, 3),
                (NodeMode::ProductionIneligible, 3)
            ]
        );
        assert_eq!(
            c.audit_kinds(),
            vec![DEV_MODE_ENABLE, DEV_MODE_DISABLE, DEV_MODE_INELIGIBLE]
        );
        let ev = audit_events(&c, DEV_MODE_INELIGIBLE);
        assert_eq!(ev[0].action, audit::ACTION_DISABLE);
        assert!(matches!(
            ev[0].actor.as_ref().and_then(|a| a.actor.as_ref()),
            Some(nv_stx_telemetry::audit::proto::actor::Actor::NodeRoot(_))
        ));
        let f = c.floors.load().unwrap();
        assert_eq!(
            (f.mode, f.development_epoch),
            (NodeMode::ProductionIneligible, epoch(3))
        );
    }
    let c = dev_card(&d.0, true);
    assert_eq!(
        c.dev.state(),
        state(NodeMode::ProductionIneligible, 3),
        "a restart reads ProductionIneligible"
    );
    // ruling R7: enable from ProductionIneligible works, epoch + 1 again
    assert_eq!(
        c.dev.enable(ROOT, &request(Some("area"))).unwrap(),
        state(NodeMode::Development, 4)
    );
}

/// SEAM-19 §3.21 "interrupted restoration stays fail-closed and recoverable" (S1.8 task 7, rulings R5, R7). A crash
/// between the `Disabling` batch and the `ProductionIneligible` batch (the second fails as an I/O error, writing
/// nothing): DENY the request answers `ERR_OUTCOME_UNKNOWN`, never a 2xx; the node is `Disabling` with the production
/// policy; an enable is refused `transition_not_allowed`; the status view owes every step. A restart resumes the
/// sequence and reaches `ProductionIneligible` at the same epoch, its `dev.mode.ineligible` record by the agent.
#[test]
fn ct_dep_18_an_interrupted_disable_resumes_at_start() {
    let d = tmp("disable-crash");
    {
        let c = dev_card(&d.0, true);
        c.dev.enable(ROOT, &request(Some("area"))).unwrap();
        c.journal.lock().unwrap().local_only_ok = Some(1);
        assert_eq!(
            c.dev.disable(ROOT, "done"),
            Err(Refused::Code(nv_stx_errors::err::ERR_OUTCOME_UNKNOWN))
        );
        assert_eq!(c.dev.state(), state(NodeMode::Disabling, 3));
        assert_eq!(c.dev.state().admission(), AdmissionMode::Production);
        assert_eq!(
            mode_history(&c),
            vec![(NodeMode::Development, 2), (NodeMode::Disabling, 3)]
        );
        assert_eq!(
            c.dev.enable(ROOT, &request(Some("area"))),
            Err(Refused::Entry {
                reasons: vec![TRANSITION_NOT_ALLOWED],
                mode: NodeMode::Disabling
            })
        );
        let v = c.dev.view().unwrap();
        assert!(!v.production_eligible);
        assert_eq!(
            v.transition.map(|t| t.remaining),
            Some(DISABLE_STEPS.iter().map(|(s, _)| *s).collect())
        );
    }
    let c = dev_card(&d.0, true);
    assert_eq!(c.dev.state(), state(NodeMode::ProductionIneligible, 3));
    assert_eq!(
        mode_history(&c),
        vec![
            (NodeMode::Development, 2),
            (NodeMode::Disabling, 3),
            (NodeMode::ProductionIneligible, 3)
        ]
    );
    let ev = audit_events(&c, DEV_MODE_INELIGIBLE);
    assert_eq!(ev.len(), 1);
    assert!(matches!(
        ev[0].actor.as_ref().and_then(|a| a.actor.as_ref()),
        Some(nv_stx_telemetry::audit::proto::actor::Actor::System(s)) if s.service == "agent"
    ));
    // a second restart has nothing left to resume
    let n = c.frames().len();
    drop(c);
    let c = dev_card(&d.0, true);
    assert_eq!(c.frames().len(), n);
    assert_eq!(c.dev.state(), state(NodeMode::ProductionIneligible, 3));
}

/// The status view in `ProductionIneligible` (ruling R7): never production-eligible, no unfinished transition, every
/// re-entry requirement pending, the production policy.
#[test]
fn the_view_of_a_disabled_node_is_requalification_pending() {
    let d = tmp("view-ineligible");
    let c = dev_card(&d.0, true);
    c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    c.dev.disable(ROOT, "done").unwrap();
    let v = c.dev.view().unwrap();
    assert_eq!(v.mode, NodeMode::ProductionIneligible);
    assert!(!v.production_eligible);
    assert!(v.transition.is_none());
    assert_eq!(v.verification_policy, "production_signed");
    assert_eq!(v.reentry_requirements.len(), 4);
    assert!(v.reentry_requirements.iter().all(|r| r.state == "pending"));
    let json = serde_json::to_value(&v).unwrap();
    assert_eq!(json["mode"], "production_ineligible");
    assert_eq!(json["development_epoch"], "3");
}

/// DENY (the ruling on refused audits): with the audit share full, a refused enable is still the same refusal and
/// writes nothing; an enable that passes its preconditions is refused `TEL_AUDIT_RESERVE_FULL` before any write, the
/// state stays `Production`: never a 2xx and never a state change.
#[test]
fn a_full_audit_share_is_never_a_success_or_a_state_change() {
    let d = tmp("audit-full");
    let c = dev_card(&d.0, false);
    c.journal.lock().unwrap().audit_full = true;
    let before = c.frames().len();
    assert!(matches!(
        c.dev.enable(ROOT, &request(Some("area"))),
        Err(Refused::Entry { .. })
    ));
    assert_eq!(c.frames().len(), before);
    let d = tmp("audit-full-pass");
    let c = dev_card(&d.0, true);
    c.journal.lock().unwrap().audit_full = true;
    let before = c.frames().len();
    assert_eq!(
        c.dev.enable(ROOT, &request(Some("area"))),
        Err(Refused::Code(tel::TEL_AUDIT_RESERVE_FULL))
    );
    assert_eq!(c.dev.state(), state(NodeMode::Production, 1));
    assert_eq!(c.frames().len(), before);
    assert_eq!(c.floors.load().unwrap().mode, NodeMode::Production);
}

/// DENY: a failed write answers `ERR_OUTCOME_UNKNOWN` and leaves the in-memory state where it was (the production
/// policy).
#[test]
fn a_failed_write_is_never_development() {
    let d = tmp("io");
    let c = dev_card(&d.0, true);
    c.journal.lock().unwrap().fail_next = true;
    assert_eq!(
        c.dev.enable(ROOT, &request(Some("area"))),
        Err(Refused::Code(nv_stx_errors::err::ERR_OUTCOME_UNKNOWN))
    );
    assert_eq!(c.dev.state(), state(NodeMode::Production, 1));
    assert_eq!(c.dev.state().admission(), AdmissionMode::Production);
    assert_eq!(c.mode_frames(), 0);
}

/// The policy each state gives the package verifier: `Development { epoch }` only in `Development`.
#[test]
fn only_development_admits_unsigned_code() {
    for mode in NodeMode::ALL {
        let want = if mode == NodeMode::Development {
            AdmissionMode::Development {
                epoch: NonZeroU64::new(4).unwrap(),
            }
        } else {
            AdmissionMode::Production
        };
        assert_eq!(state(mode, 4).admission(), want, "{mode:?}");
    }
}

/// The status view: a fresh card is production-eligible with no history; after an enable it shows the record, the
/// development policy and the pending re-entry requirements; the eight checks are named in the seam's order.
#[test]
fn the_view_projects_the_mode_record() {
    let d = tmp("view");
    let c = dev_card(&d.0, true);
    let v = c.dev.view().unwrap();
    assert_eq!(
        (v.mode, v.development_epoch.as_str(), v.production_eligible),
        (NodeMode::Production, "1", true)
    );
    assert!(v.history.is_empty() && v.reentry_requirements.is_empty());
    assert_eq!(
        v.preconditions.iter().map(|c| c.check).collect::<Vec<_>>(),
        CHECKS.to_vec()
    );
    c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    let v = c.dev.view().unwrap();
    assert_eq!(v.verification_policy, "development_unsigned_allowed");
    assert!(!v.production_eligible);
    assert_eq!(v.history.len(), 1);
    assert_eq!(v.history[0].development_epoch, "2");
    let json = serde_json::to_value(&v).unwrap();
    assert_eq!(json["mode"], "development");
    assert_eq!(json["development_epoch"], "2");
}
