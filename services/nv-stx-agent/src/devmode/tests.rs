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
    DEV_GRANT_CREATE, DEV_MODE_DISABLE, DEV_MODE_ENABLE, DEV_MODE_INELIGIBLE, DEV_MODE_REFUSED,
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

// ---------------------------------------------------------------------------------------------------------------
// Grants (WP-D1-05 task 5; XO ruling (A), nv-stx-59's amendment)
// ---------------------------------------------------------------------------------------------------------------

/// A host whose answers the test chooses.
struct FakeHost {
    start: Result<u64, PidFault>,
    boot: Option<[u8; 16]>,
    now: Option<u64>,
}

impl GrantHost for FakeHost {
    fn start_time_ticks(&self, _pid: u32) -> Result<u64, PidFault> {
        self.start
    }
    fn boot_id(&self) -> Option<[u8; 16]> {
        self.boot
    }
    fn boottime_ms(&self) -> Option<u64> {
        self.now
    }
}

const LIVE: FakeHost = FakeHost {
    start: Ok(777),
    boot: Some([0xb0; 16]),
    now: Some(1_000_000),
};

fn grant_req() -> GrantRequest {
    GrantRequest {
        target_build: ArtifactDigest([0x5e; 32]),
        pid: 4242,
        capabilities: vec![DebugCapability::Attach],
        ttl_ms: 60_000,
        target_kind: TargetKind::Provider,
    }
}

fn grant_frames(c: &DevCard) -> Vec<Frame> {
    c.frames()
        .into_iter()
        .filter(|f| f.record_type == grant_rec::RECORD_TYPE)
        .collect()
}

/// ALLOW: in development the grant binds the epoch the check read, the host's start time, boot and clock, and the
/// grant and its `dev.grant.create` record are one batch; the mode, the floors and the `0x8050` history are untouched.
#[test]
fn a_grant_in_development_binds_the_current_epoch_and_is_one_batch_with_its_audit() {
    let d = tmp("grant-allow");
    let c = dev_card(&d.0, true);
    c.dev.enable(ROOT, &request(Some("nvme1n1p1"))).unwrap();
    let floors = c.floors.load().unwrap();
    let floors = (floors.mode, floors.development_epoch);
    let before = c.frames().len();
    let view = c.dev.create_grant_on(ROOT, &grant_req(), &LIVE).unwrap();
    let frames = c.frames();
    let new: Vec<u16> = frames[before..].iter().map(|f| f.record_type).collect();
    assert_eq!(new, vec![grant_rec::RECORD_TYPE, AUDIT_RECORD]);
    let rec = grant_rec::decode(&frames[before].payload, frames[before].payload_version).unwrap();
    assert_eq!(rec.development_epoch, epoch(2));
    assert_eq!(
        (rec.start_time_ticks, rec.boot_id, rec.issued_boottime_ms),
        (777, [0xb0; 16], 1_000_000)
    );
    assert_eq!(rec.grant_id.to_text(), view.grant_id);
    assert_eq!(view.development_epoch, "2");
    assert_eq!(view.capabilities, vec!["attach"]);
    assert_eq!(rec.remaining_ms(&[0xb0; 16], 1_000_000), Some(60_000));
    assert_eq!(c.audit_kinds().last(), Some(&DEV_GRANT_CREATE));
    assert_eq!(c.dev.state(), state(NodeMode::Development, 2));
    let after = c.floors.load().unwrap();
    assert_eq!((after.mode, after.development_epoch), floors);
    assert_eq!(c.mode_frames(), 1);
}

/// DENY: outside development (production, and after a disable) no grant is written, only the refusal record; a
/// grant of the earlier epoch is never re-bound.
#[test]
fn a_grant_outside_development_is_refused_and_writes_only_its_refusal() {
    let d = tmp("grant-prod");
    let c = dev_card(&d.0, true);
    assert_eq!(
        c.dev.create_grant_on(ROOT, &grant_req(), &LIVE),
        Err(Refused::NotInDevelopment)
    );
    c.dev.enable(ROOT, &request(Some("nvme1n1p1"))).unwrap();
    c.dev.create_grant_on(ROOT, &grant_req(), &LIVE).unwrap();
    c.dev.disable(ROOT, "done").unwrap();
    assert_eq!(
        c.dev.create_grant_on(ROOT, &grant_req(), &LIVE),
        Err(Refused::NotInDevelopment)
    );
    assert_eq!(
        grant_frames(&c).len(),
        1,
        "only the grant made in development"
    );
    let refusals = c
        .audit_kinds()
        .into_iter()
        .filter(|k| *k == DEV_MODE_REFUSED)
        .count();
    assert_eq!(refusals, 2);
}

/// DENY (nv-stx-59's condition 3): a pid whose stat is missing, unreadable or unparsable, an unreadable boot_id and an
/// unreadable clock each refuse before any write: no `0x0051`, only the refusal record.
#[test]
fn a_grant_whose_host_facts_cannot_be_read_is_refused_before_any_write() {
    let d = tmp("grant-faults");
    let c = dev_card(&d.0, true);
    c.dev.enable(ROOT, &request(Some("nvme1n1p1"))).unwrap();
    for (fault, reason) in [
        (PidFault::NotRunning, "the pid is not running"),
        (PidFault::Unreadable, "the pid's /proc stat cannot be read"),
        (
            PidFault::Unparsable,
            "the pid's /proc stat start time does not parse",
        ),
    ] {
        let host = FakeHost {
            start: Err(fault),
            ..LIVE
        };
        assert_eq!(
            c.dev.create_grant_on(ROOT, &grant_req(), &host),
            Err(Refused::Field {
                code: mgt::MGT_FIELD_INVALID,
                field: "pid",
                reason,
            })
        );
    }
    for host in [
        FakeHost { boot: None, ..LIVE },
        FakeHost { now: None, ..LIVE },
    ] {
        assert_eq!(
            c.dev.create_grant_on(ROOT, &grant_req(), &host),
            Err(Refused::Code(err::ERR_INTERNAL))
        );
    }
    assert!(grant_frames(&c).is_empty());
    let refusals = c
        .audit_kinds()
        .into_iter()
        .filter(|k| *k == DEV_MODE_REFUSED)
        .count();
    assert_eq!(refusals, 5);
    // the production host on a pid that cannot exist: the same refusal
    assert_eq!(
        c.dev.create_grant(
            ROOT,
            &GrantRequest {
                pid: u32::MAX,
                ..grant_req()
            }
        ),
        Err(Refused::Field {
            code: mgt::MGT_FIELD_INVALID,
            field: "pid",
            reason: "the pid is not running",
        })
    );
    assert!(grant_frames(&c).is_empty());
}

/// DENY: a batch the journal fails answers the persistence code (an I/O failure is ERR_OUTCOME_UNKNOWN, as for an
/// enable) and leaves no grant; a full audit reserve is TEL_AUDIT_RESERVE_FULL.
#[test]
fn a_grant_whose_batch_fails_answers_the_persistence_code() {
    let d = tmp("grant-persist");
    let c = dev_card(&d.0, true);
    c.dev.enable(ROOT, &request(Some("nvme1n1p1"))).unwrap();
    c.journal.lock().unwrap().fail_next = true;
    assert_eq!(
        c.dev.create_grant_on(ROOT, &grant_req(), &LIVE),
        Err(Refused::Code(err::ERR_OUTCOME_UNKNOWN))
    );
    c.journal.lock().unwrap().audit_full = true;
    assert_eq!(
        c.dev.create_grant_on(ROOT, &grant_req(), &LIVE),
        Err(Refused::Code(tel::TEL_AUDIT_RESERVE_FULL))
    );
    c.journal.lock().unwrap().audit_full = false;
    assert!(grant_frames(&c).is_empty());
    assert_eq!(c.dev.state(), state(NodeMode::Development, 2));
}
