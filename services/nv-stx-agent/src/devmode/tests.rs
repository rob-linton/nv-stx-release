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
use crate::journal::store::{
    AUDIT_RECORD, LocalOnlyMutation, PersistError, RebuildError, RebuildPlan, Rebuilt, Store,
};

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
    fn rebuild_plan(&self) -> Option<RebuildPlan> {
        Journal::rebuild_plan(&self.store)
    }
    fn rebuild(&mut self, ev: &DecodedAuditEvent) -> Result<Rebuilt, RebuildError> {
        Journal::rebuild(&mut self.store, ev)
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

/// The development root's store of the card under `dir`: `dev-identity`, as under the agent's state root
/// (`/var/lib/nv-stx/agent/dev-identity` on a card).
pub(crate) fn dev_identity(dir: &Path) -> PathBuf {
    dir.join("dev-identity")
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
            dev_identity(dir),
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

/// S2.12, per SEAM-19 §3.22: once the service sets the writer, the supervision state file holds the current state, and
/// every durable transition rewrites it (enable to `Development` at e + 1, disable to `ProductionIneligible` at e + 2);
/// a refused transition leaves it as it was. The file stays after the process is gone (it is in the state directory).
#[test]
fn the_supervision_state_file_follows_every_durable_transition() {
    let d = tmp("supervision-state");
    let dir = d.0.join("state");
    std::fs::create_dir(&dir).unwrap();
    let read = || -> (String, String, String) {
        let v: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join(crate::supervision_state::FILE_NAME)).unwrap(),
        )
        .unwrap();
        (
            v["mode"].as_str().unwrap_or_default().to_owned(),
            v["development_epoch"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            v["management_key_fingerprint"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        )
    };
    let s = |m: &str, e: &str| (m.to_owned(), e.to_owned(), "nvfp1:TEST".to_owned());
    {
        let c = dev_card(&d.0, true);
        c.dev.publish_supervision_state(
            crate::supervision_state::Publisher::new(
                dir.clone(),
                "nd_00000000000000000000000001".to_owned(),
                "nvfp1:TEST".to_owned(),
            ),
            "ready",
        );
        assert_eq!(read(), s("production", "1"));
        c.dev.enable(ROOT, &request(Some("area"))).unwrap();
        assert_eq!(read(), s("development", "2"));
        // a refused transition (enable from Development) writes nothing
        assert!(c.dev.enable(ROOT, &request(Some("area"))).is_err());
        assert_eq!(read(), s("development", "2"));
        c.dev.disable(ROOT, "done").unwrap();
        assert_eq!(read(), s("production_ineligible", "3"));
    }
    // the process's state is gone; the file is not
    assert_eq!(read(), s("production_ineligible", "3"));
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
    // (test clock (a)) five, the fifth pending too: no frontier source is set on this card (fail closed)
    assert_eq!(v.reentry_requirements.len(), 5);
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
    // S2.12: with the supervision state writer set, the file is withdrawn before the batch and stays withdrawn when
    // the batch's outcome is unknown (it may be durable), so recovery never reads the state being left
    let dir = d.0.join("state");
    std::fs::create_dir(&dir).unwrap();
    let p = crate::supervision_state::Publisher::new(
        dir.clone(),
        "nd_00000000000000000000000001".to_owned(),
        "nvfp1:TEST".to_owned(),
    );
    c.dev.publish_supervision_state(p.clone(), "ready");
    assert!(p.path().exists());
    c.journal.lock().unwrap().fail_next = true;
    assert_eq!(
        c.dev.enable(ROOT, &request(Some("area"))),
        Err(Refused::Code(nv_stx_errors::err::ERR_OUTCOME_UNKNOWN))
    );
    assert_eq!(c.dev.state(), state(NodeMode::Production, 1));
    assert_eq!(c.dev.state().admission(), AdmissionMode::Production);
    assert_eq!(c.mode_frames(), 0);
    assert!(!p.path().exists(), "withdrawn, not left naming production");
}

/// S2.4 (EX-D1-02), the change notice the console channel watches. DENY: a failed enable batch publishes nothing
/// (the receiver sees no change and still reads `Production` at 1), nor does a refused transition. ALLOW (after a
/// restart, as the unknown outcome latched the floors): a durable enable publishes `Development` at the new epoch 2; a
/// disable's two durable batches coalesce into one change, read as `ProductionIneligible` at 3; an interrupted disable
/// publishes the durable `Disabling` at 5 and nothing more.
#[test]
fn only_a_durable_transition_publishes_the_mode_change() {
    let d = tmp("watch");
    let c = dev_card(&d.0, true);
    let mut rx = c.dev.subscribe();
    assert_eq!(*rx.borrow_and_update(), state(NodeMode::Production, 1));

    // DENY: the batch fails (an unknown outcome); nothing is published
    c.journal.lock().unwrap().fail_next = true;
    assert!(c.dev.enable(ROOT, &request(Some("area"))).is_err());
    assert!(
        !rx.has_changed().unwrap(),
        "a failed persist publishes nothing"
    );
    assert_eq!(*rx.borrow(), state(NodeMode::Production, 1));
    // a transition the state does not leave from writes no transition either
    assert!(c.dev.disable(ROOT, "done").is_err());
    assert!(!rx.has_changed().unwrap(), "a refusal publishes nothing");
    // the floors latched on the unknown outcome: a restart reads the journal again
    drop((rx, c));
    let c = dev_card(&d.0, true);
    assert_eq!(c.dev.state(), state(NodeMode::Production, 1));
    let mut rx = c.dev.subscribe();

    // ALLOW: the durable enable
    c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    assert!(rx.has_changed().unwrap());
    assert_eq!(*rx.borrow_and_update(), state(NodeMode::Development, 2));

    // a disable's two batches, one change for a reader that was not looking in between
    c.dev.disable(ROOT, "done").unwrap();
    assert!(rx.has_changed().unwrap());
    assert_eq!(
        *rx.borrow_and_update(),
        state(NodeMode::ProductionIneligible, 3)
    );
    assert!(!rx.has_changed().unwrap());

    // an interrupted disable: only its durable first batch is published
    c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    assert_eq!(*rx.borrow_and_update(), state(NodeMode::Development, 4));
    c.journal.lock().unwrap().local_only_ok = Some(1);
    assert!(c.dev.disable(ROOT, "done").is_err());
    assert_eq!(c.dev.state(), state(NodeMode::Disabling, 5));
    assert!(rx.has_changed().unwrap());
    assert_eq!(*rx.borrow_and_update(), state(NodeMode::Disabling, 5));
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
    // the read-only projection (SEAM-17 §3.18.3) has no development-root field, so the view carries none
    assert!(
        json.as_object()
            .unwrap()
            .keys()
            .all(|k| !k.contains("root") && !k.contains("trust_domain"))
    );
}

/// The root files of the card under `dir`, sorted.
fn root_files(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dev_identity(dir))
        .map(|r| {
            r.map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// One `dev-*` leaf from the root `dev_root()` hands out, through a real proof of possession (SEAM-13 OD-ID-17 ruling
/// Q3); returns the leaf's trust domain read back through the §3.15 verifier.
fn issue_through_the_gate(c: &DevCard) -> String {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
    use nv_stx_identity::cert::IssueTime;
    use nv_stx_identity::cert::dev_root::pop_message;
    use nv_stx_identity::names::{LeafUsage, VerifiedLeaf};
    use nv_stx_types::ServiceRole;
    use nv_stx_types::id::NodeId;

    let root = c.dev.dev_root().unwrap();
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap();
    let node = NodeId::from_bytes(NODE).unwrap();
    let nonce = root.nonce().unwrap();
    let msg = pop_message(root.trust_domain(), &node, ServiceRole::Storage, &nonce);
    let pop = key.sign(&rng, &msg).unwrap();
    let now = 1_793_491_200;
    let leaf = root
        .issue(
            key.public_key().as_ref(),
            pop.as_ref(),
            &node,
            ServiceRole::Storage,
            &nonce,
            IssueTime(now),
        )
        .unwrap();
    let v = VerifiedLeaf::verify(
        &[leaf.cert_der],
        &[root.certificate()],
        rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(now)),
        LeafUsage::ClientAuth,
    )
    .unwrap();
    v.trust_domain().to_owned()
}

/// SEAM-13 OD-ID-17 (c), rulings Q1-Q2 (S1.8 task 5): no root before the first enable (DENY: `dev_root` refuses
/// outside `Development`); the enable creates it after its durable batch (0700 store, 0600 files) and it issues a
/// `dev-<id>` leaf (PRESERVE); a restart in `Development` reloads the same root (same domain and fingerprint).
#[test]
fn the_root_is_created_at_enable_and_reloaded_at_restart() {
    let d = tmp("root-enable");
    let (domain, fingerprint) = {
        let c = dev_card(&d.0, true);
        assert_eq!(c.dev.dev_root().err(), Some(RootRefusal::NotInDevelopment));
        assert!(
            root_files(&d.0).is_empty(),
            "no root before the first enable"
        );
        // XO ruling (a): the store directory itself is absent in Production
        assert!(!dev_identity(&d.0).exists(), "no store in Production");
        c.dev.enable(ROOT, &request(Some("area"))).unwrap();
        assert!(
            dev_identity(&d.0).is_dir(),
            "the store exists in Development"
        );
        assert_eq!(root_files(&d.0), ["root.der", "root.meta", "root.p8"]);
        use std::os::unix::fs::PermissionsExt;
        let dir = dev_identity(&d.0);
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for f in root_files(&d.0) {
            assert_eq!(
                fs::metadata(dir.join(&f)).unwrap().permissions().mode() & 0o777,
                0o600,
                "{f}"
            );
        }
        let root = c.dev.dev_root().unwrap();
        assert!(nv_stx_identity::names::is_dev_trust_domain(
            root.trust_domain()
        ));
        assert_eq!(issue_through_the_gate(&c), root.trust_domain());
        (root.trust_domain().to_owned(), root.fingerprint_sha256())
    };
    let c = dev_card(&d.0, true);
    assert_eq!(c.dev.state(), state(NodeMode::Development, 2));
    let root = c.dev.dev_root().unwrap();
    assert_eq!(
        (root.trust_domain(), root.fingerprint_sha256()),
        (domain.as_str(), fingerprint),
        "a restart reloads the same root"
    );
    assert_eq!(issue_through_the_gate(&c), domain);
}

/// The agent's `agent` identity at mode entry (WP-D3-17, XO ruling (i)). DENY: none before the first enable, none after
/// disable. ALLOW: at enable, and again after a restart in `Development`, a leaf with role `agent` for this card's node,
/// chaining to the entry's root, with a private key that matches it.
#[test]
fn the_agent_identity_is_issued_at_mode_entry_and_dropped_at_disable() {
    use nv_stx_identity::names::{LeafUsage, VerifiedLeaf};
    use nv_stx_identity::peer_binding::leaf_spki;
    use nv_stx_types::ServiceRole;

    let check = |c: &DevCard| {
        let root = c.dev.dev_root().unwrap();
        let a = c.dev.agent_identity().unwrap();
        let at = a.leaf().not_after.saturating_sub(60);
        let v = VerifiedLeaf::verify(
            core::slice::from_ref(&a.leaf().cert_der),
            &[root.certificate()],
            rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(at)),
            LeafUsage::ClientAuth,
        )
        .unwrap();
        assert_eq!(v.uri().role(), ServiceRole::Agent);
        assert_eq!(v.uri().node().as_bytes(), &NODE);
        assert_eq!(v.trust_domain(), root.trust_domain());
        // the held key is the leaf's key (the TLS client identity signs with it)
        let key = aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            a.private_key_pkcs8(),
        )
        .unwrap();
        use aws_lc_rs::signature::KeyPair;
        assert!(
            leaf_spki(a.leaf().cert_der.as_ref())
                .unwrap()
                .ends_with(key.public_key().as_ref())
        );
        assert!(!format!("{a:?}").contains("pkcs8"), "no key in Debug");
        a.fingerprint_hex()
    };
    let d = tmp("agent-identity");
    let first = {
        let c = dev_card(&d.0, true);
        assert_eq!(
            c.dev.agent_identity().err(),
            Some(RootRefusal::NotInDevelopment)
        );
        c.dev.enable(ROOT, &request(Some("area"))).unwrap();
        check(&c)
    };
    let c = dev_card(&d.0, true);
    let second = check(&c);
    assert_ne!(
        first, second,
        "held in memory only: a restart issues a new one"
    );
    c.dev.disable(ROOT, "done").unwrap();
    assert_eq!(
        c.dev.agent_identity().err(),
        Some(RootRefusal::NotInDevelopment)
    );
}

/// SEAM-13 OD-ID-17 ruling Q1 (S1.8 task 5): disable destroys the root in its sequence, before `ProductionIneligible`:
/// the key files are gone, `dev_root` refuses, and a restart in `ProductionIneligible` has no root. A re-entry gets a
/// new root with a new trust domain (ruling Q2).
#[test]
fn disable_destroys_the_root_and_a_restart_has_none() {
    let d = tmp("root-disable");
    let first = {
        let c = dev_card(&d.0, true);
        c.dev.enable(ROOT, &request(Some("area"))).unwrap();
        let first = c.dev.dev_root().unwrap().trust_domain().to_owned();
        assert_eq!(
            c.dev.disable(ROOT, "done").unwrap(),
            state(NodeMode::ProductionIneligible, 3)
        );
        assert!(root_files(&d.0).is_empty(), "the key files are gone");
        assert!(
            !dev_identity(&d.0).exists(),
            "the store directory is gone after disable"
        );
        assert_eq!(c.dev.dev_root().err(), Some(RootRefusal::NotInDevelopment));
        first
    };
    let c = dev_card(&d.0, true);
    assert_eq!(c.dev.state(), state(NodeMode::ProductionIneligible, 3));
    assert_eq!(c.dev.dev_root().err(), Some(RootRefusal::NotInDevelopment));
    assert!(root_files(&d.0).is_empty());
    assert!(!dev_identity(&d.0).exists());
    c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    let second = c.dev.dev_root().unwrap().trust_domain().to_owned();
    assert_ne!(second, first, "a re-entry gets a new domain");
}

/// Ruling Q1 ordering: the root is destroyed before `ProductionIneligible` is persisted. A disable whose second batch
/// fails leaves the node in `Disabling` with the root already gone (DENY: no issuance); the restart's resumed sequence
/// destroys again idempotently and reaches `ProductionIneligible` (PRESERVE).
#[test]
fn the_root_is_gone_before_production_ineligible() {
    let d = tmp("root-order");
    {
        let c = dev_card(&d.0, true);
        c.dev.enable(ROOT, &request(Some("area"))).unwrap();
        c.journal.lock().unwrap().local_only_ok = Some(1);
        assert!(c.dev.disable(ROOT, "done").is_err());
        assert_eq!(c.dev.state(), state(NodeMode::Disabling, 3));
        assert!(
            root_files(&d.0).is_empty(),
            "destroyed before the second batch"
        );
        assert_eq!(c.dev.dev_root().err(), Some(RootRefusal::NotInDevelopment));
    }
    let c = dev_card(&d.0, true);
    assert_eq!(c.dev.state(), state(NodeMode::ProductionIneligible, 3));
    assert!(root_files(&d.0).is_empty());
    assert!(!dev_identity(&d.0).exists());
}

/// XO ruling (a): a restart in the middle of a disable still removes the store. The removal fails the first time (a
/// directory left inside the store makes its `rmdir` fail), so the node stays in `Disabling` with the store present
/// (fail closed: production policy, no issuance); once the obstacle is gone, the restart's resumed sequence removes
/// the store, directory included, and reaches `ProductionIneligible`.
#[test]
fn a_restart_mid_disable_still_removes_the_store() {
    let d = tmp("root-mid-disable");
    {
        let c = dev_card(&d.0, true);
        c.dev.enable(ROOT, &request(Some("area"))).unwrap();
        fs::create_dir(dev_identity(&d.0).join("obstacle")).unwrap();
        assert_eq!(
            c.dev.disable(ROOT, "done"),
            Err(Refused::Code(mgt::MGT_LOCAL_PERSIST_FAILED))
        );
        assert_eq!(c.dev.state(), state(NodeMode::Disabling, 3));
        assert_eq!(c.dev.state().admission(), AdmissionMode::Production);
        assert!(dev_identity(&d.0).is_dir(), "the store is still there");
        assert_eq!(c.dev.dev_root().err(), Some(RootRefusal::NotInDevelopment));
    }
    fs::remove_dir(dev_identity(&d.0).join("obstacle")).unwrap();
    let c = dev_card(&d.0, true);
    assert_eq!(c.dev.state(), state(NodeMode::ProductionIneligible, 3));
    assert!(
        !dev_identity(&d.0).exists(),
        "the resumed disable removed it"
    );
}

/// The SEAM-13 owner's crash-safety condition: an agent starting outside development mode removes a root store it
/// finds (here planted as a real root: an older agent's leftover or a restored state tree) before any request, in
/// Production (never entered) and in ProductionIneligible (after a disable). PRESERVE: a start in Development keeps
/// and reloads its root.
#[test]
fn a_root_store_found_outside_development_is_removed_at_start() {
    use nv_stx_identity::cert::IssueTime;
    use nv_stx_identity::cert::dev_root::DevRoot;
    let plant = |dir: &Path| {
        DevRoot::create(&dev_identity(dir), IssueTime(1_762_400_000)).unwrap();
        assert_eq!(root_files(dir), ["root.der", "root.meta", "root.p8"]);
    };
    // Production
    let d = tmp("stray-production");
    drop(dev_card(&d.0, true));
    plant(&d.0);
    let c = dev_card(&d.0, true);
    assert_eq!(c.dev.state().mode, NodeMode::Production);
    assert!(
        !dev_identity(&d.0).exists(),
        "removed at start in Production"
    );
    assert_eq!(c.dev.dev_root().err(), Some(RootRefusal::NotInDevelopment));
    // ProductionIneligible
    let d2 = tmp("stray-ineligible");
    {
        let c = dev_card(&d2.0, true);
        c.dev.enable(ROOT, &request(Some("area"))).unwrap();
        c.dev.disable(ROOT, "done").unwrap();
    }
    plant(&d2.0);
    let c = dev_card(&d2.0, true);
    assert_eq!(c.dev.state(), state(NodeMode::ProductionIneligible, 3));
    assert!(
        !dev_identity(&d2.0).exists(),
        "removed at start in ProductionIneligible"
    );
    // PRESERVE: Development keeps its root across a restart
    let d3 = tmp("kept-development");
    let domain = {
        let c = dev_card(&d3.0, true);
        c.dev.enable(ROOT, &request(Some("area"))).unwrap();
        c.dev.dev_root().unwrap().trust_domain().to_owned()
    };
    let c = dev_card(&d3.0, true);
    assert!(dev_identity(&d3.0).is_dir());
    assert_eq!(c.dev.dev_root().unwrap().trust_domain(), domain);
}

/// Ruling "a missing or corrupt root in Development is a typed error that keeps the node in Development and refuses
/// issuance" (S1.8 task 5): a damaged root is `Fault(Corrupt)`, a removed one `Fault(Missing)`; the node stays in
/// `Development` with the development policy; disable still completes (PRESERVE).
#[test]
fn a_damaged_root_in_development_is_a_fault_that_keeps_development() {
    let d = tmp("root-fault");
    {
        let c = dev_card(&d.0, true);
        c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    }
    fs::write(dev_identity(&d.0).join("root.der"), b"damaged").unwrap();
    {
        let c = dev_card(&d.0, true);
        assert_eq!(c.dev.state(), state(NodeMode::Development, 2));
        assert_eq!(
            c.dev.state().admission(),
            AdmissionMode::Development {
                epoch: NonZeroU64::new(2).unwrap()
            }
        );
        assert_eq!(
            c.dev.dev_root().err(),
            Some(RootRefusal::Fault(RootFault::Corrupt))
        );
    }
    for f in root_files(&d.0) {
        fs::remove_file(dev_identity(&d.0).join(f)).unwrap();
    }
    let c = dev_card(&d.0, true);
    assert_eq!(c.dev.state(), state(NodeMode::Development, 2));
    assert_eq!(
        c.dev.dev_root().err(),
        Some(RootRefusal::Fault(RootFault::Missing))
    );
    assert_eq!(
        c.dev.disable(ROOT, "done").unwrap(),
        state(NodeMode::ProductionIneligible, 3)
    );
}

/// A root that cannot be created at enable (the store path is not a directory): the durable transition stands
/// (`Development`, never rolled back) with `Fault(Unavailable)`; a disable then cannot destroy the store and stays in
/// `Disabling` (`MGT_LOCAL_PERSIST_FAILED`, fail closed: production policy); once the path is cleared a restart resumes
/// and reaches `ProductionIneligible`.
#[test]
fn a_root_that_cannot_be_created_is_a_fault_and_disable_fails_closed() {
    let d = tmp("root-create-fails");
    {
        let c = dev_card(&d.0, true);
        fs::write(dev_identity(&d.0), b"not a directory").unwrap();
        assert_eq!(
            c.dev.enable(ROOT, &request(Some("area"))).unwrap(),
            state(NodeMode::Development, 2)
        );
        assert_eq!(
            c.dev.dev_root().err(),
            Some(RootRefusal::Fault(RootFault::Unavailable))
        );
        assert_eq!(
            c.dev.disable(ROOT, "done"),
            Err(Refused::Code(mgt::MGT_LOCAL_PERSIST_FAILED))
        );
        assert_eq!(c.dev.state(), state(NodeMode::Disabling, 3));
        assert_eq!(c.dev.state().admission(), AdmissionMode::Production);
    }
    fs::remove_file(dev_identity(&d.0)).unwrap();
    let c = dev_card(&d.0, true);
    assert_eq!(c.dev.state(), state(NodeMode::ProductionIneligible, 3));
}

// ---- S5.5 (WP-D4-05) 1b: `development requalify` (SEAM-19 §3.21; CT-DEP-18, CT-ID-20, the local half)

/// A requalification's live facts, as a test sets them.
struct FakeFacts {
    packages: PackageFacts,
    decision: Option<crate::attest::DeviceDecision>,
}

impl RequalificationFacts for FakeFacts {
    fn packages(&self) -> PackageFacts {
        self.packages
    }
    fn device_decision(&self) -> Option<Arc<crate::attest::DeviceDecision>> {
        self.decision.clone().map(Arc::new)
    }
}

/// Every package fact restored.
const RESTORED: PackageFacts = PackageFacts {
    development_artifacts: Some(0),
    core_verified: Some(true),
    providers_verified: Some(true),
};

/// A verified production device decision at `key_epoch`, issued well after the test card's wall origin (so after its
/// disable began).
fn decision(key_epoch: u64) -> crate::attest::DeviceDecision {
    crate::attest::DeviceDecision {
        bytes: b"device-decision".to_vec(),
        admission_id: [0x5a; 16],
        generation: 1,
        issued_at_ms: 1_793_491_200_000 + 3_600_000,
        not_after_ms: 1_793_491_200_000 + 7_200_000,
        signer: [0x11; 16],
        key_epoch,
        production: true,
    }
}

/// Test clock (a): storage's test-clock frontier as a test scripts it. `stored` is the frontier inspect reads; a discard
/// at its generation removes it when `honours` (storage's CP-019), and leaves it when not (a lost race). `None` stored
/// with `reachable` false is storage down.
struct FakeFrontiers {
    stored: Mutex<Option<FrontierInspect>>,
    honours: bool,
    reachable: bool,
    calls: Mutex<Vec<String>>,
}

impl FakeFrontiers {
    fn new(stored: FrontierInspect, honours: bool) -> Arc<Self> {
        Arc::new(Self {
            stored: Mutex::new(Some(stored)),
            honours,
            reachable: true,
            calls: Mutex::new(Vec::new()),
        })
    }
    fn down() -> Arc<Self> {
        Arc::new(Self {
            stored: Mutex::new(None),
            honours: false,
            reachable: false,
            calls: Mutex::new(Vec::new()),
        })
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl test_clock::FrontierSource for FakeFrontiers {
    fn inspect(&self) -> Option<FrontierInspect> {
        self.calls.lock().unwrap().push("inspect".into());
        if !self.reachable {
            return None;
        }
        *self.stored.lock().unwrap()
    }
    fn discard(&self, expected_generation: u64) -> Option<test_clock::Discard> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("discard {expected_generation}"));
        if !self.reachable {
            return None;
        }
        let mut s = self.stored.lock().unwrap();
        match *s {
            Some(FrontierInspect::TestClock { generation })
                if generation == expected_generation && self.honours =>
            {
                *s = Some(FrontierInspect::Absent);
                Some(test_clock::Discard::Discarded)
            }
            Some(FrontierInspect::Absent) => Some(test_clock::Discard::Absent),
            _ => Some(test_clock::Discard::Kept),
        }
    }
}

/// Test clock (c): storage's test-clock script operation as the re-entry reaches it: `answers` decides whether the clear
/// is answered (storage held no script); the clears are counted. A set or get is never sent by the re-entry.
struct FakeScripts {
    answers: bool,
    clears: AtomicU32,
}

impl FakeScripts {
    fn new(answers: bool) -> Arc<Self> {
        Arc::new(Self {
            answers,
            clears: AtomicU32::new(0),
        })
    }
    fn clears(&self) -> u32 {
        self.clears.load(Ordering::SeqCst)
    }
}

impl test_clock::ScriptSink for FakeScripts {
    fn set(
        &self,
        _: std::num::NonZeroU64,
        _: &test_clock::ScriptSpec,
    ) -> Result<test_clock::ScriptSpec, nv_stx_errors::ErrorCode> {
        panic!("the re-entry never sets a script")
    }
    fn get(&self) -> Result<Option<test_clock::ScriptSpec>, nv_stx_errors::ErrorCode> {
        panic!("the re-entry never reads a script")
    }
    fn clear(&self) -> Option<bool> {
        self.clears.fetch_add(1, Ordering::SeqCst);
        self.answers.then_some(false)
    }
}

/// A card disabled after one development cycle (`ProductionIneligible` at epoch 3), with `facts` set, a frontier
/// source answering that the test clock was never used (no frontier) and a script operation that answers the clear.
fn disabled_card(tag: &str, facts: FakeFacts) -> (TmpDir, DevCard) {
    let d = tmp(tag);
    let c = dev_card(&d.0, true);
    c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    c.dev.disable(ROOT, "done").unwrap();
    c.dev.set_requalification_facts(Arc::new(facts));
    c.dev
        .set_test_clock_frontiers(FakeFrontiers::new(FrontierInspect::Absent, true));
    c.dev.set_test_clock_scripts(FakeScripts::new(true));
    (d, c)
}

fn refused_with(reasons: &[&'static str]) -> Result<ModeState, Refused> {
    Err(Refused::Entry {
        reasons: reasons.to_vec(),
        mode: NodeMode::ProductionIneligible,
    })
}

/// DENY (CT-DEP-18, the node of today): every other requirement restored, a verified production admission at the
/// card's key epoch, and the requalification is still refused, naming `credentials_not_rotated` alone: no MK recovery
/// rotation exists in this build (slice 2), so a real node stays `credentials_rotated: pending`. Nothing is written,
/// the refusal is audited with action 105, and the status view shows the checklist naming exactly that.
#[test]
fn a_requalification_without_an_mk_rotation_is_refused_and_says_so() {
    let (_d, c) = disabled_card(
        "requalify-unrotated",
        FakeFacts {
            packages: RESTORED,
            decision: Some(decision(1)),
        },
    );
    let state_frames = |c: &DevCard| {
        c.frames()
            .iter()
            .filter(|f| f.record_type != AUDIT_RECORD)
            .count()
    };
    let before = state_frames(&c);
    assert_eq!(
        c.dev.requalify(ROOT, "signed core back"),
        refused_with(&["credentials_not_rotated"])
    );
    assert_eq!(c.dev.state(), state(NodeMode::ProductionIneligible, 3));
    let refused = audit_events(&c, DEV_MODE_REFUSED);
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].action, audit::ACTION_REQUALIFY);
    assert_eq!(state_frames(&c), before, "no state record written");
    assert_eq!(c.mode_frames(), 3);
    let v = c.dev.view().unwrap();
    assert!(!v.production_eligible);
    let r = v
        .requalification
        .clone()
        .expect("the checklist while production_ineligible");
    assert!(!r.complete);
    assert_eq!(r.missing, vec!["credentials_not_rotated"]);
    let failed: Vec<&str> = r
        .checks
        .iter()
        .filter(|k| k.passed != Some(true))
        .map(|k| k.check)
        .collect();
    assert_eq!(failed, vec!["credentials_rotated"]);
    let states: Vec<(&str, &str)> = v
        .reentry_requirements
        .iter()
        .map(|q| (q.requirement, q.state))
        .collect();
    assert_eq!(
        states,
        vec![
            ("verified_core_restored", "met"),
            ("unsigned_artifacts_removed", "met"),
            ("credentials_rotated", "pending"),
            ("fresh_admission", "met"),
            ("test_clock_frontiers_discarded", "met"),
        ]
    );
    let json = serde_json::to_value(&v).unwrap();
    assert_eq!(
        json["requalification"]["missing"][0],
        "credentials_not_rotated"
    );
}

/// DENY (CT-ID-20: a flag cleared by hand never completes it): with no live facts at all every requirement but the
/// sanitized state (the development root is gone after the disable) is named, in key order, and (test clock (a)) with
/// no frontier source the fifth requirement last.
#[test]
fn a_requalification_without_live_facts_names_every_requirement() {
    let d = tmp("requalify-no-facts");
    let c = dev_card(&d.0, true);
    c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    c.dev.disable(ROOT, "done").unwrap();
    assert_eq!(
        c.dev.requalify(ROOT, "r"),
        refused_with(&[
            "dev_artifacts_present",
            "core_not_restored",
            "providers_or_config_not_restored",
            "credentials_not_rotated",
            "no_fresh_admission",
            "test_clock_frontiers_discarded",
        ])
    );
    assert_eq!(c.dev.state(), state(NodeMode::ProductionIneligible, 3));
}

/// DENY: each live fact that is not restored is named alone (the key epoch aside, which no build can rotate yet), and
/// an admission that is not the verifier's production decision at the card's key epoch, or was issued before the
/// disable began, is not fresh.
#[test]
fn each_unrestored_fact_and_each_unfit_admission_is_named() {
    let unknown = |f: fn(&mut PackageFacts)| {
        let mut p = RESTORED;
        f(&mut p);
        p
    };
    const ROT: &str = "credentials_not_rotated";
    let cases: [(
        PackageFacts,
        Option<crate::attest::DeviceDecision>,
        [&str; 2],
    ); 8] = [
        (
            unknown(|p| p.development_artifacts = Some(1)),
            Some(decision(1)),
            ["dev_artifacts_present", ROT],
        ),
        (
            unknown(|p| p.development_artifacts = None),
            Some(decision(1)),
            ["dev_artifacts_present", ROT],
        ),
        (
            unknown(|p| p.core_verified = Some(false)),
            Some(decision(1)),
            ["core_not_restored", ROT],
        ),
        (
            unknown(|p| p.core_verified = None),
            Some(decision(1)),
            ["core_not_restored", ROT],
        ),
        (
            unknown(|p| p.providers_verified = Some(false)),
            Some(decision(1)),
            ["providers_or_config_not_restored", ROT],
        ),
        (RESTORED, None, [ROT, "no_fresh_admission"]),
        (
            RESTORED,
            Some(crate::attest::DeviceDecision {
                production: false,
                ..decision(1)
            }),
            [ROT, "no_fresh_admission"],
        ),
        (RESTORED, Some(decision(2)), [ROT, "no_fresh_admission"]),
    ];
    for (i, (packages, decision, want)) in cases.into_iter().enumerate() {
        let (_d, c) = disabled_card(
            &format!("requalify-case-{i}"),
            FakeFacts { packages, decision },
        );
        assert_eq!(c.dev.requalify(ROOT, "r"), refused_with(&want), "case {i}");
    }
    // an admission issued before the disable began (a pre-disable decision held over)
    let (_d, c) = disabled_card(
        "requalify-stale-admission",
        FakeFacts {
            packages: RESTORED,
            decision: Some(crate::attest::DeviceDecision {
                issued_at_ms: 1_793_491_200_000 - 1,
                ..decision(1)
            }),
        },
    );
    assert_eq!(
        c.dev.requalify(ROOT, "r"),
        refused_with(&["credentials_not_rotated", "admission_not_fresh"])
    );
}

/// DENY: requalify leaves only `ProductionIneligible`: a node never entered, in `Development`, is refused with
/// `transition_not_allowed` and audited with action 105; the never-entered view has no checklist and stays eligible.
#[test]
fn requalify_leaves_only_production_ineligible() {
    let d = tmp("requalify-sources");
    let c = dev_card(&d.0, true);
    c.dev.set_requalification_facts(Arc::new(FakeFacts {
        packages: RESTORED,
        decision: Some(decision(1)),
    }));
    assert_eq!(
        c.dev.requalify(ROOT, "r"),
        Err(Refused::Entry {
            reasons: vec![TRANSITION_NOT_ALLOWED],
            mode: NodeMode::Production
        })
    );
    let v = c.dev.view().unwrap();
    assert!(v.production_eligible && v.requalification.is_none());
    c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    assert_eq!(
        c.dev.requalify(ROOT, "r"),
        Err(Refused::Entry {
            reasons: vec![TRANSITION_NOT_ALLOWED],
            mode: NodeMode::Development
        })
    );
    assert!(c.dev.view().unwrap().requalification.is_none());
    assert_eq!(c.dev.state(), state(NodeMode::Development, 2));
    let refused = audit_events(&c, DEV_MODE_REFUSED);
    assert_eq!(refused.len(), 2);
    assert!(refused.iter().all(|e| e.action == audit::ACTION_REQUALIFY));
}

/// S5.5 (WP-D4-05 task 5; CT-ID-20, CT-DEP-18, the local half): an interrupted restoration stays fail-closed and is
/// recoverable. A card disabled, restored and MK-rotated (`credentials_rotated`), with a fresh production admission at
/// the rotated key epoch, has every requirement met.
/// DENY: its requalification's one batch fails to write. The answer is `ERR_OUTCOME_UNKNOWN`, the state stays
/// `ProductionIneligible` at the same epoch, the view fails closed (the floors latched on the unknown outcome) and a
/// retry before a restart is refused, and no `0x8050` record and no `dev.mode.requalify` audit record are written.
/// After a restart the card is still `ProductionIneligible` and not production-eligible.
/// ALLOW (recoverable): after the restart, the same requalification with the same facts reaches `Production`, the view
/// is production-eligible, and a second restart still reads `Production`.
#[test]
fn an_interrupted_requalification_stays_ineligible_and_a_retry_after_restart_reaches_production() {
    use nv_stx_telemetry::audit::kinds::DEV_MODE_REQUALIFY;
    let facts = || {
        Arc::new(FakeFacts {
            packages: RESTORED,
            decision: Some(decision(2)),
        })
    };
    let (d, c) = disabled_card(
        "requalify-interrupted",
        FakeFacts {
            packages: RESTORED,
            decision: Some(decision(2)),
        },
    );
    assert_eq!(
        c.dev.rotate_mk(ROOT, "dev exit").unwrap().key_epoch.get(),
        2
    );
    let modes = c.mode_frames();
    c.journal.lock().unwrap().fail_next = true;
    assert_eq!(
        c.dev.requalify(ROOT, "re-entry"),
        Err(Refused::Code(nv_stx_errors::err::ERR_OUTCOME_UNKNOWN))
    );
    assert_eq!(c.dev.state(), state(NodeMode::ProductionIneligible, 3));
    assert_eq!(c.dev.state().admission(), AdmissionMode::Production);
    // the floors latched on the unknown outcome: the view fails closed (never a production-eligible answer) and a
    // retry before the restart is refused, until the restart refolds the journal
    assert_eq!(
        c.dev.view().map(|v| v.production_eligible),
        Err(nv_stx_errors::err::ERR_OUTCOME_UNKNOWN)
    );
    assert!(matches!(
        c.dev.requalify(ROOT, "re-entry"),
        Err(Refused::Code(_))
    ));
    assert_eq!(c.dev.state(), state(NodeMode::ProductionIneligible, 3));
    assert_eq!(c.mode_frames(), modes, "no 0x8050 record written");
    assert!(audit_events(&c, DEV_MODE_REQUALIFY).is_empty());
    drop(c);
    // restart: the interruption left nothing to resume and nothing that reads as production
    let c = dev_card(&d.0, true);
    assert_eq!(c.dev.state(), state(NodeMode::ProductionIneligible, 3));
    assert!(!c.dev.view().unwrap().production_eligible);
    assert_eq!(c.mode_frames(), modes);
    // ALLOW: the retry, with every requirement still met live, completes
    c.dev.set_requalification_facts(facts());
    c.dev
        .set_test_clock_frontiers(FakeFrontiers::new(FrontierInspect::Absent, true));
    c.dev.set_test_clock_scripts(FakeScripts::new(true));
    assert_eq!(
        c.dev.requalify(ROOT, "re-entry"),
        Ok(state(NodeMode::Production, 3))
    );
    let v = c.dev.view().unwrap();
    assert!(v.production_eligible);
    assert_eq!(c.mode_frames(), modes + 1);
    assert_eq!(audit_events(&c, DEV_MODE_REQUALIFY).len(), 1);
    drop(c);
    let c = dev_card(&d.0, true);
    assert_eq!(c.dev.state(), state(NodeMode::Production, 3));
    assert!(c.dev.view().unwrap().production_eligible);
}

// ---- Test-clock slice (a): the fifth re-entry requirement `test_clock_frontiers_discarded` (nv-stx3's SEAM-17/19
// rulings (1)-(5), SCC-op ruling (5); nv-stx5's SEAM-03 condition 5)

/// A disabled card with every other requirement met (restored, MK-rotated, a fresh production admission at the rotated
/// key epoch), and `frontiers` as storage's test-clock frontier.
fn ready_card(tag: &str, frontiers: Arc<FakeFrontiers>) -> (TmpDir, DevCard) {
    ready_card_with(tag, frontiers, |_| {})
}

/// [`ready_card`], with `during` run inside the development epoch (after the enable, before the disable), and a script
/// operation that answers the clear.
fn ready_card_with(
    tag: &str,
    frontiers: Arc<FakeFrontiers>,
    during: impl FnOnce(&DevCard),
) -> (TmpDir, DevCard) {
    ready_card_scripts(tag, frontiers, FakeScripts::new(true), during)
}

/// [`ready_card_with`], with `scripts` as storage's test-clock script operation (test clock (c)).
fn ready_card_scripts(
    tag: &str,
    frontiers: Arc<FakeFrontiers>,
    scripts: Arc<FakeScripts>,
    during: impl FnOnce(&DevCard),
) -> (TmpDir, DevCard) {
    let d = tmp(tag);
    let c = dev_card(&d.0, true);
    c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    during(&c);
    c.dev.disable(ROOT, "done").unwrap();
    c.dev.set_requalification_facts(Arc::new(FakeFacts {
        packages: RESTORED,
        decision: Some(decision(2)),
    }));
    assert_eq!(
        c.dev.rotate_mk(ROOT, "dev exit").unwrap().key_epoch.get(),
        2
    );
    c.dev.set_test_clock_frontiers(frontiers);
    c.dev.set_test_clock_scripts(scripts);
    (d, c)
}

fn reentry(v: &DevelopmentModeView) -> Vec<(&'static str, &'static str)> {
    v.reentry_requirements
        .iter()
        .map(|q| (q.requirement, q.state))
        .collect()
}

/// The first four requirements met, the fifth `state`.
fn first_four_met_and(state: &'static str) -> Vec<(&'static str, &'static str)> {
    vec![
        ("verified_core_restored", "met"),
        ("unsigned_artifacts_removed", "met"),
        ("credentials_rotated", "met"),
        ("fresh_admission", "met"),
        ("test_clock_frontiers_discarded", state),
    ]
}

/// ALLOW (ruling (2)): a card whose test clock was never used (no frontier) meets the fifth requirement at once: one
/// inspect, no discard, and the re-entry reaches `Production`. A production frontier is the same, and never discarded.
#[test]
fn tclk_a_a_never_used_card_meets_the_requirement_and_reenters() {
    for (i, stored) in [FrontierInspect::Absent, FrontierInspect::Production]
        .into_iter()
        .enumerate()
    {
        let f = FakeFrontiers::new(stored, true);
        let (_d, c) = ready_card(&format!("tclk-never-used-{i}"), Arc::clone(&f));
        assert_eq!(reentry(&c.dev.view().unwrap()), first_four_met_and("met"));
        f.calls.lock().unwrap().clear();
        assert_eq!(
            c.dev.requalify(ROOT, "re-entry"),
            Ok(state(NodeMode::Production, 3))
        );
        assert_eq!(f.calls(), ["inspect"], "{stored:?}: no discard");
        assert!(c.dev.view().unwrap().production_eligible);
    }
}

/// DENY (rulings (3), (5)): a test-clock frontier storage keeps (the discard lost a race, or another generation) leaves
/// the requirement pending, and the re-entry is refused naming `test_clock_frontiers_discarded` alone, audited, the
/// node still `ProductionIneligible`. The view lists five, the first four unchanged and met.
#[test]
fn tclk_a_a_test_clock_frontier_left_refuses_the_reentry_naming_the_requirement() {
    let f = FakeFrontiers::new(FrontierInspect::TestClock { generation: 7 }, false);
    let (_d, c) = ready_card("tclk-left", Arc::clone(&f));
    let v = c.dev.view().unwrap();
    assert_eq!(reentry(&v), first_four_met_and("pending"));
    assert_eq!(f.calls(), ["inspect"], "the view never discards");
    f.calls.lock().unwrap().clear();
    let refused_before = audit_events(&c, DEV_MODE_REFUSED).len();
    assert_eq!(
        c.dev.requalify(ROOT, "re-entry"),
        refused_with(&["test_clock_frontiers_discarded"])
    );
    // the discard ran before the evaluation, at the inspected generation, and the evaluation read again
    assert_eq!(f.calls(), ["inspect", "discard 7", "inspect"]);
    assert_eq!(c.dev.state(), state(NodeMode::ProductionIneligible, 3));
    assert_eq!(audit_events(&c, DEV_MODE_REFUSED).len(), refused_before + 1);
    assert!(!c.dev.view().unwrap().production_eligible);
}

/// ALLOW (ruling (4)): the re-entry discards a test-clock frontier first, so after the discard the requirement is met
/// and the re-entry reaches `Production`; the view of the requalified node lists five, all met.
#[test]
fn tclk_a_after_the_discard_the_requirement_is_met_and_the_reentry_completes() {
    let f = FakeFrontiers::new(FrontierInspect::TestClock { generation: 7 }, true);
    let (_d, c) = ready_card("tclk-discarded", Arc::clone(&f));
    assert_eq!(
        reentry(&c.dev.view().unwrap()),
        first_four_met_and("pending")
    );
    f.calls.lock().unwrap().clear();
    assert_eq!(
        c.dev.requalify(ROOT, "re-entry"),
        Ok(state(NodeMode::Production, 3))
    );
    assert_eq!(f.calls(), ["inspect", "discard 7", "inspect"]);
    assert_eq!(*f.stored.lock().unwrap(), Some(FrontierInspect::Absent));
    let v = c.dev.view().unwrap();
    assert!(v.production_eligible);
    assert_eq!(reentry(&v), first_four_met_and("met"));
}

/// DENY (rulings (3), (5); SCC-op (5)): storage down (no answer) and no frontier source at all are pending, and the
/// re-entry is refused naming the requirement; nothing is written.
#[test]
fn tclk_a_storage_down_or_no_source_is_pending_and_refused() {
    let f = FakeFrontiers::down();
    let (_d, c) = ready_card("tclk-down", Arc::clone(&f));
    assert_eq!(
        reentry(&c.dev.view().unwrap()),
        first_four_met_and("pending")
    );
    let modes = c.mode_frames();
    assert_eq!(
        c.dev.requalify(ROOT, "re-entry"),
        refused_with(&["test_clock_frontiers_discarded"])
    );
    assert_eq!(c.mode_frames(), modes, "no 0x8050 record written");
    // a card with every fact met but no frontier source (never wired) is refused the same way
    let d = tmp("tclk-no-source");
    let c = dev_card(&d.0, true);
    c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    c.dev.disable(ROOT, "done").unwrap();
    c.dev.set_requalification_facts(Arc::new(FakeFacts {
        packages: RESTORED,
        decision: Some(decision(2)),
    }));
    assert_eq!(
        c.dev.rotate_mk(ROOT, "dev exit").unwrap().key_epoch.get(),
        2
    );
    assert_eq!(
        reentry(&c.dev.view().unwrap()),
        first_four_met_and("pending")
    );
    assert_eq!(
        c.dev.requalify(ROOT, "re-entry"),
        refused_with(&["test_clock_frontiers_discarded"])
    );
}

// ---- Test-clock slice (c): production re-entry clears storage's test-clock script (nv-stx3's ruling (ii), REQUIRED)

/// ALLOW: the re-entry clears storage's script once, after the frontier discard, and completes.
#[test]
fn tclk_c_the_reentry_clears_the_test_clock_script_and_completes() {
    let f = FakeFrontiers::new(FrontierInspect::Absent, true);
    let scripts = FakeScripts::new(true);
    let (_d, c) = ready_card_scripts("tclk-c-clear", f, Arc::clone(&scripts), |_| {});
    assert_eq!(scripts.clears(), 0, "the view never clears");
    assert_eq!(reentry(&c.dev.view().unwrap()), first_four_met_and("met"));
    assert_eq!(scripts.clears(), 0, "the view never clears");
    assert_eq!(
        c.dev.requalify(ROOT, "re-entry"),
        Ok(state(NodeMode::Production, 3))
    );
    assert_eq!(scripts.clears(), 1);
}

/// DENY (fail closed, (a)'s rules): storage not answering the script clear, or no script operation at all, leaves the
/// test-clock state pending: the re-entry is refused naming `test_clock_frontiers_discarded`, nothing is written and
/// the node stays `ProductionIneligible`.
#[test]
fn tclk_c_no_answer_to_the_script_clear_refuses_the_reentry() {
    let f = FakeFrontiers::new(FrontierInspect::Absent, true);
    let scripts = FakeScripts::new(false);
    let (_d, c) = ready_card_scripts("tclk-c-noclear", f, Arc::clone(&scripts), |_| {});
    let modes = c.mode_frames();
    assert_eq!(
        c.dev.requalify(ROOT, "re-entry"),
        refused_with(&["test_clock_frontiers_discarded"])
    );
    assert_eq!(scripts.clears(), 1);
    assert_eq!(c.mode_frames(), modes, "no 0x8050 record written");
    assert_eq!(c.dev.state(), state(NodeMode::ProductionIneligible, 3));
    // no script operation wired at all: the same refusal
    let d = tmp("tclk-c-nosink");
    let c = dev_card(&d.0, true);
    c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    c.dev.disable(ROOT, "done").unwrap();
    c.dev.set_requalification_facts(Arc::new(FakeFacts {
        packages: RESTORED,
        decision: Some(decision(2)),
    }));
    assert_eq!(
        c.dev.rotate_mk(ROOT, "dev exit").unwrap().key_epoch.get(),
        2
    );
    c.dev
        .set_test_clock_frontiers(FakeFrontiers::new(FrontierInspect::Absent, true));
    assert_eq!(
        c.dev.requalify(ROOT, "re-entry"),
        refused_with(&["test_clock_frontiers_discarded"])
    );
}

// ---- Test-clock slice (a2): the agent-only card (nv-stx3's SEAM-17/19 ruling on (a)'s M1): met with no storage call
// only with no storage role AND no storage launch record in the host journal; anything else asks storage

/// A storage `RoleActivation` (`0x0084`) record, as the storage launcher journals one before it launches storage.
fn journal_storage_activation(c: &DevCard, state: nv_stx_config::role_activation::ActivationState) {
    let record = nv_stx_config::role_activation::RoleActivation {
        role: nv_stx_types::topology::ServiceRole::Storage,
        artifact: nv_stx_types::artifact::ArtifactDigest::from_cbe([7; 32]),
        generation: NonZeroU64::MIN,
        state,
    };
    crate::mgmt::role_launch::append(&mut *c.journal.lock().unwrap(), &record).unwrap();
}

/// ALLOW (a2): an agent-only card (no storage role) whose host journal records no storage launch in this epoch (nor
/// ever) meets `test_clock_frontiers_discarded` with no storage call: storage is not there (the source is down) and is
/// never asked, by the view or the re-entry, and the re-entry reaches `Production`.
#[test]
fn tclk_a2_an_agent_only_card_without_a_storage_launch_meets_the_requirement_and_reenters() {
    let f = FakeFrontiers::down();
    let (_d, c) = ready_card("tclk-a2-agent-only", Arc::clone(&f));
    c.dev.set_storage_role(false);
    assert_eq!(reentry(&c.dev.view().unwrap()), first_four_met_and("met"));
    assert_eq!(
        c.dev.requalify(ROOT, "re-entry"),
        Ok(state(NodeMode::Production, 3))
    );
    assert!(f.calls().is_empty(), "no storage call: {:?}", f.calls());
    let v = c.dev.view().unwrap();
    assert!(v.production_eligible);
    assert_eq!(reentry(&v), first_four_met_and("met"));
}

/// DENY (a2; (a)'s behaviour kept): with the storage role present, or the role never set (read as present), and storage
/// unreachable, the requirement is pending and the re-entry is refused naming it; storage was asked.
#[test]
fn tclk_a2_a_storage_role_with_storage_unreachable_is_pending_and_refused() {
    for role in [Some(true), None] {
        let f = FakeFrontiers::down();
        let (_d, c) = ready_card(&format!("tclk-a2-role-{role:?}"), Arc::clone(&f));
        if let Some(r) = role {
            c.dev.set_storage_role(r);
        }
        assert_eq!(
            reentry(&c.dev.view().unwrap()),
            first_four_met_and("pending"),
            "{role:?}"
        );
        let modes = c.mode_frames();
        assert_eq!(
            c.dev.requalify(ROOT, "re-entry"),
            refused_with(&["test_clock_frontiers_discarded"]),
            "{role:?}"
        );
        assert_eq!(f.calls(), ["inspect", "inspect"], "{role:?}: storage asked");
        assert_eq!(c.mode_frames(), modes, "no 0x8050 record written");
    }
}

/// DENY (a2): storage was launched in this development epoch (its `RoleActivation` record journalled inside the
/// epoch) and the storage role was removed afterwards (node configuration is local and editable): the record keeps the
/// requirement on the storage path, so with storage unreachable it is pending and the re-entry is refused.
#[test]
fn tclk_a2_a_storage_role_removed_after_a_launch_this_epoch_is_pending_and_refused() {
    use nv_stx_config::role_activation::ActivationState;
    for (i, st) in [ActivationState::Active, ActivationState::Activating]
        .into_iter()
        .enumerate()
    {
        let f = FakeFrontiers::down();
        let (_d, c) = ready_card_with(&format!("tclk-a2-removed-{i}"), Arc::clone(&f), |c| {
            journal_storage_activation(c, st);
        });
        c.dev.set_storage_role(false);
        assert_eq!(
            reentry(&c.dev.view().unwrap()),
            first_four_met_and("pending"),
            "{st:?}"
        );
        assert_eq!(
            c.dev.requalify(ROOT, "re-entry"),
            refused_with(&["test_clock_frontiers_discarded"]),
            "{st:?}"
        );
        assert_eq!(c.dev.state(), state(NodeMode::ProductionIneligible, 3));
        assert_eq!(f.calls(), ["inspect", "inspect"], "{st:?}: storage asked");
    }
}

/// DENY (a2): a storage launch record that cannot be read (an undecodable `0x0084` payload) proves nothing: with no
/// storage role and storage unreachable, the requirement is pending and the re-entry is refused.
#[test]
fn tclk_a2_an_unreadable_launch_record_is_pending_and_refused() {
    use nv_stx_config::role_activation::{PAYLOAD_VERSION, RECORD_TYPE};
    let f = FakeFrontiers::down();
    let (_d, c) = ready_card_with("tclk-a2-unreadable", Arc::clone(&f), |c| {
        c.journal
            .lock()
            .unwrap()
            .append_batch(&[(RECORD_TYPE, PAYLOAD_VERSION, vec![0xff])])
            .unwrap();
    });
    c.dev.set_storage_role(false);
    assert_eq!(
        reentry(&c.dev.view().unwrap()),
        first_four_met_and("pending")
    );
    assert_eq!(
        c.dev.requalify(ROOT, "re-entry"),
        refused_with(&["test_clock_frontiers_discarded"])
    );
    assert_eq!(f.calls(), ["inspect", "inspect"], "storage asked");
}

/// DENY (a2, pilot review HIGH): a bed build always counts as the storage role, so `test_clock_frontiers_discarded`
/// never takes the agent-only shortcut there. Bed storage is started outside the helper (no RoleActivation record), and
/// the bed is the only build whose CP-019 accepts a test-clock frontier. A product build derives the role from the
/// storage account at the agent's start only (q192 G3: the launcher itself is built on every card). Pinned in `lifecycle/serve.rs` with comments and whitespace removed: the derivation runs in
/// the process start, which a unit test cannot drive.
#[test]
fn tclk_a2_a_bed_build_always_counts_as_the_storage_role() {
    let src: String = include_str!("../lifecycle/serve.rs")
        .lines()
        .map(|l| l.find("//").map_or(l, |c| &l[..c]))
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let pin = "#[cfg(feature=\"bed-probe-root\")]letbed_storage=true;\
               #[cfg(not(feature=\"bed-probe-root\"))]letbed_storage=false;\
               letstorage_role=storage_account||bed_storage;";
    assert_eq!(src.matches(pin).count(), 1, "the storage-role derivation");
}
