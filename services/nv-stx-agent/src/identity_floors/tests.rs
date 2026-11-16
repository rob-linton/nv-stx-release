//! Unit tests of the journal-backed floor store (S1b), on the real `Store` in a temporary directory and a real
//! file-backed key store. Every handle is dropped before the next open: the journal lock admits one store at a time.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_config::devmode::NodeMode;
use nv_stx_identity::keystore::FileKeyStore;
use nv_stx_identity::node::activate;
use nv_stx_types::generation::{AdmissionGeneration, DevelopmentEpoch, TrustBundleGeneration};
use nv_stx_types::topology::ServiceRole;

use super::*;
use crate::journal::store::Store;

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn tmp(tag: &str) -> TmpDir {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-identity-floors-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    TmpDir(p)
}

const NODE: [u8; 16] = [7; 16];

/// The real journal, with an optional injected write failure and an optional forced read-only state (the state an I/O
/// error of another record owner leaves the shared store in).
struct FaultJournal {
    store: Store,
    fail_next: bool,
    force_read_only: bool,
}
impl Journal for FaultJournal {
    fn append_batch(&mut self, records: &[(u16, u16, Vec<u8>)]) -> Result<u64, PersistError> {
        if self.force_read_only {
            return Err(PersistError::ReadOnly);
        }
        if std::mem::take(&mut self.fail_next) {
            return Err(PersistError::Io(io::Error::other("injected")));
        }
        self.store.append_batch(records)
    }
    fn append_recovery_action(
        &mut self,
        records: &[(u16, u16, Vec<u8>)],
    ) -> Result<u64, PersistError> {
        if self.force_read_only {
            return Err(PersistError::ReadOnly);
        }
        if std::mem::take(&mut self.fail_next) {
            return Err(PersistError::Io(io::Error::other("injected")));
        }
        // the store's own Recovery class (a 0x0100 and a state record required)
        self.store
            .append::<crate::journal::store::RecoveryAction>(records)
    }
    fn frames(&self) -> &[Frame] {
        self.store.frames()
    }
    fn tombstones(&self) -> &[nv_stx_journal::tombstone::Tombstone] {
        self.store.tombstones()
    }
    fn read_only(&self) -> bool {
        self.force_read_only || self.store.read_only().is_some()
    }
}

/// A second, independent floor store over the journal a `Card::with` handle holds (the store's flock admits one
/// `Store`; two handles over that one store is the case the sync covers).
fn second(j: &Arc<Mutex<FaultJournal>>, keys: Keys) -> JournalFloorStore {
    let dynj: Arc<Mutex<dyn Journal>> = j.clone();
    JournalFloorStore::open(dynj, keys).unwrap()
}

/// Appends one record through the open journal (never a second `Store::open`, which the flock refuses).
fn append_through(j: &Arc<Mutex<FaultJournal>>, record_type: u16, payload: Vec<u8>) {
    j.lock()
        .unwrap()
        .store
        .append_batch(&[(record_type, PAYLOAD_VERSION, payload)])
        .unwrap();
}

/// One card: a journal directory and an `MK` key store.
struct Card {
    dir: TmpDir,
    fks: Arc<FileKeyStore>,
}

impl Card {
    fn new(tag: &str) -> Self {
        let dir = tmp(tag);
        let fks = Arc::new(FileKeyStore::create(dir.0.join("keys")).unwrap());
        Card { dir, fks }
    }
    fn keys(&self) -> Keys {
        self.fks.clone()
    }
    fn jdir(&self) -> PathBuf {
        self.dir.0.join("journal")
    }
    /// Opens the journal and a floor store with `keys`, runs `f`, then drops both (a restart boundary).
    fn with<R>(
        &self,
        keys: Keys,
        f: impl FnOnce(&Arc<Mutex<FaultJournal>>, &JournalFloorStore) -> R,
    ) -> R {
        let j = Arc::new(Mutex::new(FaultJournal {
            // each `with` is a restart boundary: the reopen settles (Store::open_settled)
            store: Store::open_settled(&self.jdir(), NODE).unwrap(),
            fail_next: false,
            force_read_only: false,
        }));
        let dynj: Arc<Mutex<dyn Journal>> = j.clone();
        let s = JournalFloorStore::open(dynj, keys).unwrap();
        f(&j, &s)
    }
    fn load(&self) -> Result<IdentityFloors, FloorError> {
        self.with(self.keys(), |_, s| s.load())
    }
    /// A card activated (`node::activate`) with its first floors written.
    fn activated(tag: &str) -> (Card, ActivatedIdentity) {
        let card = Card::new(tag);
        let a = card.with(card.keys(), |_, s| {
            let a = activate(&*card.fks).unwrap();
            s.create_initial(&a).unwrap();
            a
        });
        (card, a)
    }
    /// Appends one raw record with the store's own framing (valid CRCs), outside the floor store.
    fn raw_append(&self, record_type: u16, payload: Vec<u8>) {
        self.raw_append_v(record_type, 1, payload);
    }
    /// [`Card::raw_append`] with `payload_version` `v`.
    fn raw_append_v(&self, record_type: u16, v: u16, payload: Vec<u8>) {
        let mut st = Store::open_settled(&self.jdir(), NODE).unwrap();
        st.append_batch(&[(record_type, v, payload)]).unwrap();
    }
    fn mac(&self) -> [u8; 32] {
        *self.fks.derive_secret(MK_KEY_NAME, MAC_KEY_INFO).unwrap()
    }
}

fn frames_of(j: &Arc<Mutex<FaultJournal>>) -> usize {
    j.lock().unwrap().store.frames().len()
}

#[test]
fn fresh_card_is_not_activated_then_create_initial_persists() {
    let card = Card::new("fresh");
    let f = card.with(card.keys(), |_, s| {
        assert_eq!(s.load(), Err(FloorError::NotActivated));
        assert_eq!(s.advance(|_| Ok(())), Err(FloorError::NotActivated));
        let a = activate(&*card.fks).unwrap();
        let f = s.create_initial(&a).unwrap();
        assert_eq!(f.node_id.as_bytes(), &a.node_id);
        assert_eq!(f.mode, NodeMode::Production);
        assert_eq!(s.load().unwrap(), f);
        // a second activation on the same handle never writes a second first record
        assert_eq!(
            s.create_initial(&a),
            Err(FloorError::Immutable {
                field: FloorField::NodeId
            })
        );
        f
    });
    // restart: the same floors come back, and a second activation is still refused
    card.with(card.keys(), |j, s| {
        assert_eq!(s.load().unwrap(), f);
        let before = frames_of(j);
        let again = ActivatedIdentity {
            node_id: [9; 16],
            key_epoch: 1,
            algorithm: "ecdsa-p256-sha256",
            mk_spki_der: card.fks.public_key_spki(MK_KEY_NAME).unwrap(),
            fingerprint: f.mk_fingerprint,
        };
        assert_eq!(
            s.create_initial(&again),
            Err(FloorError::Immutable {
                field: FloorField::NodeId
            })
        );
        assert_eq!(frames_of(j), before);
    });
}

#[test]
fn create_initial_refuses_an_activation_that_is_not_the_stores_mk() {
    let card = Card::new("foreign-activation");
    let other = Card::new("foreign-activation-other");
    let foreign = activate(&*other.fks).unwrap();
    activate(&*card.fks).unwrap();
    // the card's journal is still empty, but its key store now has its own MK: the open sees MK without floors
    assert_eq!(
        card.load(),
        Err(FloorError::Damaged("an MK exists without identity floors"))
    );
    // with no MK at open (fresh card) and a foreign activation, the write is refused
    let fresh = Card::new("foreign-activation-fresh");
    fresh.with(fresh.keys(), |j, s| {
        let before = frames_of(j);
        assert_eq!(
            s.create_initial(&foreign),
            Err(FloorError::Damaged("no MK in the key store"))
        );
        activate(&*fresh.fks).unwrap();
        assert_eq!(
            s.create_initial(&foreign),
            Err(FloorError::Damaged(
                "the activation is not the key store's MK"
            ))
        );
        assert_eq!(frames_of(j), before);
    });
}

#[test]
fn advance_is_durable_and_a_decrease_writes_nothing() {
    let (card, _) = Card::activated("advance");
    let next = card.with(card.keys(), |j, s| {
        let before = frames_of(j);
        // PRESERVE: a legitimate advance is written once
        let next = s
            .advance(|f| {
                f.trust_bundle_generation = Some(TrustBundleGeneration::new(3).unwrap());
                f.set_role(ServiceRole::Storage, AdmissionGeneration::new(2).unwrap());
                Ok(())
            })
            .unwrap();
        assert_eq!(frames_of(j), before + 1);
        // an unchanged advance writes nothing
        assert_eq!(s.advance(|_| Ok(())).unwrap(), next);
        assert_eq!(frames_of(j), before + 1);
        // DENY: a decrease is ID_FLOOR_ROLLBACK and nothing is written
        let e = s
            .advance(|f| {
                f.trust_bundle_generation = Some(TrustBundleGeneration::new(2).unwrap());
                Ok(())
            })
            .unwrap_err();
        assert_eq!(
            e,
            FloorError::Rollback {
                field: FloorField::TrustBundleGeneration
            }
        );
        assert_eq!(e.code().unwrap().as_str(), "ID_FLOOR_ROLLBACK");
        assert_eq!(frames_of(j), before + 1);
        assert_eq!(s.load().unwrap(), next);
        // MK rotation is not in this slice
        let rot = s.advance(|f| {
            f.key_epoch = f.key_epoch.next().unwrap();
            f.mk_fingerprint = NodeFingerprint::from_bytes([0x5a; 32]);
            Ok(())
        });
        assert_eq!(
            rot,
            Err(FloorError::Unsupported(
                "MK rotation (SEAM-13 §3.5) is not in this slice"
            ))
        );
        assert_eq!(frames_of(j), before + 1);
        // a mode or development-epoch advance needs its 0x8050 record in the same batch (SEAM-19 §3.21); alone it
        // would latch the node at the next open, so it is refused and nothing is written
        let unsupported = Err(FloorError::Unsupported(
            "a mode or development-epoch advance travels with its 0x8050 record (SEAM-19 §3.21)",
        ));
        let mode = s.advance(|f| {
            f.mode = NodeMode::EnteringDevelopment;
            Ok(())
        });
        assert_eq!(mode, unsupported);
        let epoch = s.advance(|f| {
            f.development_epoch = f.development_epoch.next().unwrap();
            Ok(())
        });
        assert_eq!(epoch, unsupported);
        assert_eq!(frames_of(j), before + 1);
        assert_eq!(s.load().unwrap(), next);
        next
    });
    // the advance survived a restart, and the refused ones left nothing behind
    assert_eq!(card.load().unwrap(), next);
}

#[test]
fn an_older_record_appended_is_a_rollback_never_fresh() {
    let (card, a) = Card::activated("rollback");
    let old = card.load().unwrap();
    card.with(card.keys(), |_, s| {
        s.advance(|f| {
            f.set_role(ServiceRole::Agent, AdmissionGeneration::new(5).unwrap());
            Ok(())
        })
        .unwrap();
    });
    // replay the older, validly sealed record after the newer one
    card.raw_append(RECORD_TYPE, old.encode(&card.mac()).unwrap());
    card.with(card.keys(), |j, s| {
        let e = s.load().unwrap_err();
        assert_eq!(
            e,
            FloorError::Rollback {
                field: FloorField::RoleAdmission(ServiceRole::Agent)
            }
        );
        assert_eq!(e.code().unwrap().as_str(), "ID_FLOOR_ROLLBACK");
        // latched: no advance, no re-activation, nothing written
        let before = frames_of(j);
        assert_eq!(s.advance(|_| Ok(())), Err(e.clone()));
        assert_eq!(s.create_initial(&a), Err(e));
        assert_eq!(frames_of(j), before);
    });
}

#[test]
fn an_edited_middle_record_is_damaged() {
    let (card, _) = Card::activated("edited");
    let first = card.load().unwrap();
    // a validly framed record (the store computes the CRCs) whose MAC does not match its body
    let mut forged = first.clone();
    forged.set_role(ServiceRole::Lb, AdmissionGeneration::new(1).unwrap());
    let mut bytes = forged.encode(&card.mac()).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    card.raw_append(RECORD_TYPE, bytes);
    // and a valid later record, so the edited one sits in the middle between consistent neighbours
    let mut later = forged.clone();
    later.set_role(ServiceRole::Lb, AdmissionGeneration::new(2).unwrap());
    card.raw_append(RECORD_TYPE, later.encode(&card.mac()).unwrap());
    assert_eq!(
        card.load(),
        Err(FloorError::Damaged("floor_mac does not verify"))
    );
}

#[test]
fn mk_without_floors_and_floors_without_mk_are_damaged() {
    // the step-3 crash window: MK created, floors never written
    let card = Card::new("mk-only");
    activate(&*card.fks).unwrap();
    assert_eq!(
        card.load(),
        Err(FloorError::Damaged("an MK exists without identity floors"))
    );
    // floors whose MK is gone (an empty key store over the old journal)
    let (card, _) = Card::activated("floors-only");
    let empty: Keys = Arc::new(FileKeyStore::create(card.dir.0.join("keys2")).unwrap());
    assert_eq!(
        card.with(empty, |_, s| s.load()),
        Err(FloorError::Damaged("identity floors exist without an MK"))
    );
    // PRESERVE: the card's own key store still loads them
    assert!(card.load().is_ok());
}

#[test]
fn a_swapped_mk_is_damaged() {
    let (card, _) = Card::activated("swapped");
    // another card's key store, with its own MK, over this journal: the MAC key differs too
    let other = Card::new("swapped-other");
    activate(&*other.fks).unwrap();
    assert_eq!(
        card.with(other.keys(), |_, s| s.load()),
        Err(FloorError::Damaged("floor_mac does not verify"))
    );
}

#[test]
fn a_record_naming_another_mk_is_damaged() {
    // a record sealed under this card's MAC key but naming another fingerprint
    let (card, _) = Card::activated("other-fp");
    let mut f = card.load().unwrap();
    f.set_role(ServiceRole::Lb, AdmissionGeneration::new(1).unwrap());
    f.mk_fingerprint = NodeFingerprint::from_bytes([0x77; 32]);
    card.raw_append(RECORD_TYPE, f.encode(&card.mac()).unwrap());
    assert_eq!(
        card.load(),
        Err(FloorError::Damaged(
            "a floors record does not name the current MK"
        ))
    );
}

/// A `0x8050` v1 record of `mode` at `epoch` by uid 0.
fn mode_rec_of(mode: NodeMode, epoch: u64) -> DevelopmentModeRecord {
    DevelopmentModeRecord {
        mode,
        development_epoch: DevelopmentEpoch::new(epoch).unwrap(),
        actor_uid: 0,
        actor_tty: None,
        requalification: None,
    }
}

/// PRESERVE (SEAM-19 §3.21, the reader that replaces the interim rule): a v1 `0x8050` frame written with its floor
/// advance no longer latches the floor reader damaged; it drives the mode floor, at open and on a live handle, and
/// the history of an enable then a disable reads as the last record.
#[test]
fn a_v1_mode_record_drives_the_floor_and_no_longer_latches() {
    let (card, _) = Card::activated("mode-v1");
    let entered = card.with(card.keys(), |j, s| {
        let before = frames_of(j);
        let f = s
            .advance_mode(&mode_rec_of(NodeMode::Development, 2), &[])
            .unwrap();
        assert_eq!(frames_of(j), before + 2, "the floors and the mode record");
        assert_eq!(s.load().unwrap(), f, "the live handle");
        f
    });
    assert_eq!(
        (entered.mode, entered.development_epoch.get()),
        (NodeMode::Development, 2)
    );
    assert_eq!(card.load().unwrap(), entered, "a restart reads the same");
    card.with(card.keys(), |j, s| {
        s.advance_mode(&mode_rec_of(NodeMode::Disabling, 3), &[])
            .unwrap();
        let frames = j.lock().unwrap().store.frames().to_vec();
        assert_eq!(
            persisted_mode(&frames).unwrap(),
            (NodeMode::Disabling, DevelopmentEpoch::new(3).unwrap())
        );
        assert_eq!(mode_records(&frames).unwrap().len(), 2);
    });
    let f = card.load().unwrap();
    assert_eq!(
        (f.mode, f.development_epoch.get()),
        (NodeMode::Disabling, 3)
    );
}

/// S1.8 task 7, ruling R1: an equal epoch is accepted only for the step `Disabling → ProductionIneligible` (and, for a
/// v2 requalification only, `ProductionIneligible → Production`; nv-stx3's v2 ruling). The rule over every pair of modes; ALLOW: `advance_mode` writes that step and a restart reads it. DENY: every other
/// equal-epoch step and a lower epoch are a `DevelopmentEpoch` rollback, from `advance_mode` (nothing written) and
/// from the reader at open (a replayed completion, an equal epoch after `Development`).
#[test]
fn an_equal_epoch_is_accepted_only_to_complete_a_disable() {
    use NodeMode::{Development, Disabling, Production, ProductionIneligible};
    let e = |n| DevelopmentEpoch::new(n).unwrap();
    for p in NodeMode::ALL {
        for n in NodeMode::ALL {
            assert_eq!(
                follows((p, e(3)), (n, e(3)), false),
                p == Disabling && n == ProductionIneligible,
                "{p:?} -> {n:?}"
            );
            assert!(
                !follows((p, e(3)), (n, e(2)), false),
                "{p:?} -> {n:?} lower"
            );
            // DENY (CT-DEP-18): a v1 record never reaches Production, at any epoch
            assert_eq!(
                follows((p, e(3)), (n, e(4)), false),
                n != Production,
                "{p:?} -> {n:?} higher"
            );
            // a requalification (v2) is exactly ProductionIneligible -> Production at the same epoch
            assert_eq!(
                follows((p, e(3)), (n, e(3)), true),
                p == ProductionIneligible && n == Production,
                "{p:?} -> {n:?} requalify"
            );
            assert!(
                !follows((p, e(3)), (n, e(4)), true),
                "{p:?} -> {n:?} requalify higher"
            );
            assert!(
                !follows((p, e(3)), (n, e(2)), true),
                "{p:?} -> {n:?} requalify lower"
            );
        }
    }
    let rollback = FloorError::Rollback {
        field: FloorField::DevelopmentEpoch,
    };
    let (card, _) = Card::activated("mode-equal-epoch");
    card.with(card.keys(), |j, s| {
        s.advance_mode(&mode_rec_of(Development, 2), &[]).unwrap();
        s.advance_mode(&mode_rec_of(Disabling, 3), &[]).unwrap();
        let before = frames_of(j);
        for (m, ep) in [
            (Disabling, 3),
            (Development, 3),
            (Production, 3),
            (ProductionIneligible, 2),
        ] {
            assert_eq!(
                s.advance_mode(&mode_rec_of(m, ep), &[]),
                Err(ModeWriteError::Floors(rollback.clone())),
                "{m:?} at {ep}"
            );
        }
        assert_eq!(frames_of(j), before, "a refused step writes nothing");
        let f = s
            .advance_mode(&mode_rec_of(ProductionIneligible, 3), &[])
            .unwrap();
        assert_eq!(
            (f.mode, f.development_epoch.get()),
            (ProductionIneligible, 3)
        );
        assert_eq!(
            s.advance_mode(&mode_rec_of(ProductionIneligible, 3), &[]),
            Err(ModeWriteError::Floors(rollback.clone())),
            "a replayed completion"
        );
    });
    let f = card.load().unwrap();
    assert_eq!(
        (f.mode, f.development_epoch.get()),
        (ProductionIneligible, 3),
        "a restart reads it"
    );
    card.raw_append(
        DEVELOPMENT_MODE_RECORD,
        mode_rec::encode(&mode_rec_of(ProductionIneligible, 3)).unwrap(),
    );
    assert_eq!(card.load(), Err(rollback.clone()), "a replayed completion");
    let (card, _) = Card::activated("mode-equal-other");
    card.with(card.keys(), |_, s| {
        s.advance_mode(&mode_rec_of(Development, 2), &[]).unwrap();
    });
    card.raw_append(
        DEVELOPMENT_MODE_RECORD,
        mode_rec::encode(&mode_rec_of(Disabling, 2)).unwrap(),
    );
    assert_eq!(
        card.load(),
        Err(rollback),
        "an equal epoch after Development"
    );
}

/// DENY: a `0x8050` frame of an unknown `payload_version` still latches the reader damaged, never `Production`; so
/// does a v1 frame its codec refuses.
#[test]
fn an_unknown_mode_payload_version_still_latches_damaged() {
    let good = mode_rec::encode(&mode_rec_of(NodeMode::Development, 2)).unwrap();
    for v in [0u16, 3, u16::MAX] {
        let (card, _) = Card::activated("mode-unknown-version");
        card.raw_append_v(DEVELOPMENT_MODE_RECORD, v, good.clone());
        assert_eq!(
            card.load(),
            Err(FloorError::Damaged(
                "a 0x8050 mode record has an unknown payload_version"
            )),
            "payload_version {v}"
        );
    }
    // v2 is the requalification version: a v1 body (no key 5) under it does not decode
    let (card, _) = Card::activated("mode-v1-body-as-v2");
    card.raw_append_v(DEVELOPMENT_MODE_RECORD, 2, good.clone());
    assert_eq!(
        card.load(),
        Err(FloorError::Damaged("a 0x8050 mode record does not decode"))
    );
    let (card, _) = Card::activated("mode-undecodable");
    card.raw_append(DEVELOPMENT_MODE_RECORD, vec![0xa0]);
    assert_eq!(
        card.load(),
        Err(FloorError::Damaged("a 0x8050 mode record does not decode"))
    );
}

/// DENY: a mode record written without its floor advance (the floors still `Production` at 1) is a rollback of the
/// mode; one on a card with no floors is damage; an epoch that does not rise is a rollback.
#[test]
fn mode_records_that_break_the_cross_check_are_refused() {
    let dev2 = mode_rec::encode(&mode_rec_of(NodeMode::Development, 2)).unwrap();
    let (card, _) = Card::activated("mode-alone");
    card.raw_append(DEVELOPMENT_MODE_RECORD, dev2.clone());
    assert_eq!(
        card.load(),
        Err(FloorError::Rollback {
            field: FloorField::Mode
        })
    );
    let card = Card::new("mode-no-floors");
    card.raw_append(DEVELOPMENT_MODE_RECORD, dev2.clone());
    assert_eq!(
        card.load(),
        Err(FloorError::Damaged(
            "a 0x8050 mode record exists without identity floors"
        ))
    );
    let (card, _) = Card::activated("mode-epoch-flat");
    card.with(card.keys(), |_, s| {
        s.advance_mode(&mode_rec_of(NodeMode::Development, 2), &[])
            .unwrap();
    });
    card.raw_append(DEVELOPMENT_MODE_RECORD, dev2);
    assert_eq!(
        card.load(),
        Err(FloorError::Rollback {
            field: FloorField::DevelopmentEpoch
        })
    );
}

/// DENY: `advance_mode` refuses an epoch that does not rise and writes nothing; a failed write is outcome unknown and
/// latches the handle; a journal refusal writes nothing and answers its code.
#[test]
fn advance_mode_refusals_write_nothing_and_a_failed_write_latches() {
    let (card, _) = Card::activated("mode-refusals");
    card.with(card.keys(), |j, s| {
        let before = frames_of(j);
        assert_eq!(
            s.advance_mode(&mode_rec_of(NodeMode::Development, 1), &[]),
            Err(ModeWriteError::Floors(FloorError::Rollback {
                field: FloorField::DevelopmentEpoch
            }))
        );
        j.lock().unwrap().force_read_only = true;
        assert_eq!(
            s.advance_mode(&mode_rec_of(NodeMode::Development, 2), &[]),
            Err(ModeWriteError::Journal(
                nv_stx_errors::mgt::MGT_LOCAL_PERSIST_FAILED
            )),
            "a read-only journal refuses before any write, never latched"
        );
        j.lock().unwrap().force_read_only = false;
        assert_eq!(frames_of(j), before);
        assert_eq!(s.load().unwrap().mode, NodeMode::Production);
        j.lock().unwrap().fail_next = true;
        assert_eq!(
            s.advance_mode(&mode_rec_of(NodeMode::Development, 2), &[]),
            Err(ModeWriteError::Journal(
                nv_stx_errors::err::ERR_OUTCOME_UNKNOWN
            ))
        );
        assert_eq!(s.load(), Err(FloorError::OutcomeUnknown));
    });
}

/// PRESERVE (CT-DEP-86 with a mode transition): the floors owner still folds after `advance_mode`; the mode record is
/// kept, and the reopened card reads the same mode.
#[test]
fn floors_fold_after_a_mode_transition() {
    let (card, _) = Card::activated("mode-fold");
    card.with(card.keys(), |_, s| {
        s.advance(|f| {
            f.trust_bundle_generation = Some(TrustBundleGeneration::new(2).unwrap());
            Ok(())
        })
        .unwrap();
        s.advance_mode(&mode_rec_of(NodeMode::Development, 2), &[])
            .unwrap();
    });
    let want = card.load().unwrap();
    let mut st = Store::open_settled(&card.jdir(), NODE).unwrap();
    st.compact(&[&IdentityFloorsFold::new(card.keys())])
        .unwrap()
        .expect("compacted");
    assert_eq!(floors_frames(&st).len(), 1);
    assert_eq!(mode_records(st.frames()).unwrap().len(), 1);
    drop(st);
    assert_eq!(card.load().unwrap(), want);
}

#[test]
fn floors_ahead_of_the_mode_record_are_a_rollback() {
    // floors claiming development epoch 2 on a journal with no mode record (never entered)
    let (card, _) = Card::activated("ahead");
    let mut f = card.load().unwrap();
    f.development_epoch = DevelopmentEpoch::new(2).unwrap();
    card.raw_append(RECORD_TYPE, f.encode(&card.mac()).unwrap());
    assert_eq!(
        card.load(),
        Err(FloorError::Rollback {
            field: FloorField::DevelopmentEpoch
        })
    );
    // and a mode other than Production
    let (card, _) = Card::activated("ahead-mode");
    let mut f = card.load().unwrap();
    f.mode = NodeMode::Development;
    card.raw_append(RECORD_TYPE, f.encode(&card.mac()).unwrap());
    assert_eq!(
        card.load(),
        Err(FloorError::Rollback {
            field: FloorField::Mode
        })
    );
}

#[test]
fn a_failed_write_is_outcome_unknown_and_latches() {
    let (card, _) = Card::activated("io");
    card.with(card.keys(), |j, s| {
        j.lock().unwrap().fail_next = true;
        let e = s
            .advance(|f| {
                f.set_role(ServiceRole::Kms, AdmissionGeneration::new(1).unwrap());
                Ok(())
            })
            .unwrap_err();
        assert_eq!(e, FloorError::OutcomeUnknown);
        // latched: the handle never answers "not applied"
        assert_eq!(s.load(), Err(FloorError::OutcomeUnknown));
        assert_eq!(s.advance(|_| Ok(())), Err(FloorError::OutcomeUnknown));
        // the latch is per handle and sticky (SEAM-20 INV-ERR-13): another handle's later write moves the journal,
        // and the latched handle still answers the latch, never a refold
        let b = second(j, card.keys());
        let before = frames_of(j);
        b.advance(|f| {
            f.set_role(ServiceRole::Lb, AdmissionGeneration::new(1).unwrap());
            Ok(())
        })
        .unwrap();
        assert_eq!(frames_of(j), before + 1);
        assert_eq!(s.load(), Err(FloorError::OutcomeUnknown));
        assert_eq!(s.advance(|_| Ok(())), Err(FloorError::OutcomeUnknown));
    });
    // the restart refold decides: the injected failure wrote nothing, so the floors are the earlier ones
    assert_eq!(card.load().unwrap().role(ServiceRole::Kms), None);
}

#[test]
fn a_damaged_journal_is_damaged_never_fresh() {
    let (card, _) = Card::activated("ro");
    // flip a byte of the first frame (the segment's JournalHeader) so the scan finds a CRC mismatch before the tail
    let seg = fs::read_dir(card.jdir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.file_name().unwrap().to_string_lossy().starts_with("log-"))
        .unwrap();
    let mut b = fs::read(&seg).unwrap();
    b[10] ^= 0xff;
    fs::write(&seg, b).unwrap();
    assert_eq!(
        card.load(),
        Err(FloorError::Damaged("the host journal is read-only"))
    );
}

#[test]
fn a_failed_first_write_is_outcome_unknown_and_latches() {
    // DENY (nv-stx3's review of #641): create_initial's failed write latches the handle like advance's does
    let card = Card::new("io-initial");
    card.with(card.keys(), |j, s| {
        let a = activate(&*card.fks).unwrap();
        let before = frames_of(j);
        j.lock().unwrap().fail_next = true;
        assert_eq!(s.create_initial(&a), Err(FloorError::OutcomeUnknown));
        // latched: the handle never answers "not applied" and never retries the first record
        assert_eq!(s.load(), Err(FloorError::OutcomeUnknown));
        assert_eq!(s.create_initial(&a), Err(FloorError::OutcomeUnknown));
        assert_eq!(frames_of(j), before);
    });
    // the restart refold decides: the injected failure wrote nothing, so this is the step-3 crash window
    assert_eq!(
        card.load(),
        Err(FloorError::Damaged("an MK exists without identity floors"))
    );
}

#[test]
fn floors_that_appear_after_open_are_never_written_twice() {
    // DENY (nv-stx3's review of #641): another writer's first record lands between open and create_initial
    let card = Card::new("after-open");
    let written = card.with(card.keys(), |j, s| {
        assert_eq!(s.load(), Err(FloorError::NotActivated));
        let a = activate(&*card.fks).unwrap();
        let node = NodeId::from_bytes(a.node_id).unwrap();
        let first = IdentityFloors::initial(node, a.fingerprint)
            .encode(&card.mac())
            .unwrap();
        j.lock()
            .unwrap()
            .store
            .append_batch(&[(RECORD_TYPE, PAYLOAD_VERSION, first)])
            .unwrap();
        let before = frames_of(j);
        assert_eq!(
            s.create_initial(&a),
            Err(FloorError::Immutable {
                field: FloorField::NodeId
            })
        );
        assert_eq!(frames_of(j), before);
        // PRESERVE (S4c advisory, nv-stx3 on #655): the handle now serves the other writer's floors, never
        // "not activated", and advances from them
        assert_eq!(s.load().unwrap().node_id, node);
        s.advance(|f| {
            f.set_role(ServiceRole::Kms, AdmissionGeneration::new(1).unwrap());
            Ok(())
        })
        .unwrap();
        assert_eq!(frames_of(j), before + 1);
        node
    });
    // PRESERVE: the record the other writer wrote is the card's floors, and the advance landed on it
    let f = card.load().unwrap();
    assert_eq!(f.node_id, written);
    assert_eq!(f.mode, NodeMode::Production);
    assert!(f.role(ServiceRole::Kms).is_some());
}

/// DENY on the create_initial path: a fresh card is opened, activated, and gets `payload` as a floors record before
/// `create_initial`. The record fails the open-time checks, so the call that finds it answers that error, every later
/// call answers it too, and nothing is written.
fn deny_after_open(tag: &str, want: FloorError, payload: impl FnOnce(&Card) -> Vec<u8>) {
    let card = Card::new(tag);
    card.with(card.keys(), |j, s| {
        assert_eq!(s.load(), Err(FloorError::NotActivated));
        let a = activate(&*card.fks).unwrap();
        append_through(j, RECORD_TYPE, payload(&card));
        let before = frames_of(j);
        assert_eq!(s.create_initial(&a), Err(want.clone()));
        assert_eq!(s.load(), Err(want.clone()));
        assert_eq!(s.advance(|_| Ok(())), Err(want.clone()));
        assert_eq!(s.create_initial(&a), Err(want.clone()));
        assert_eq!(frames_of(j), before);
    });
}

#[test]
fn floors_that_appear_after_open_naming_another_mk_latch() {
    // a record sealed under this card's MAC key that names another card's MK: refused like at open, never served
    let other = Card::new("appear-other-mk-b");
    let b = activate(&*other.fks).unwrap();
    deny_after_open(
        "appear-other-mk",
        FloorError::Damaged("a floors record does not name the current MK"),
        |card| {
            IdentityFloors::initial(NodeId::from_bytes(b.node_id).unwrap(), b.fingerprint)
                .encode(&card.mac())
                .unwrap()
        },
    );
}

#[test]
fn floors_that_appear_after_open_under_a_wrong_mac_latch() {
    let other = Card::new("appear-bad-mac-b");
    let b = activate(&*other.fks).unwrap();
    deny_after_open(
        "appear-bad-mac",
        FloorError::Damaged("floor_mac does not verify"),
        |_| {
            IdentityFloors::initial(NodeId::from_bytes(b.node_id).unwrap(), b.fingerprint)
                .encode(&[0x5a; 32])
                .unwrap()
        },
    );
}

#[test]
fn a_second_handle_advances_from_the_journal_not_its_stale_view() {
    // DENY + PRESERVE (/check-your-plan H1): two handles over one journal; B advances, then A advances from what the
    // journal holds, never from its older view, so A's record keeps B's role and the next open is not a rollback
    let (card, _) = Card::activated("two-handles");
    card.with(card.keys(), |j, a| {
        let b = second(j, card.keys());
        b.advance(|f| {
            f.set_role(ServiceRole::Kms, AdmissionGeneration::new(1).unwrap());
            Ok(())
        })
        .unwrap();
        assert!(a.load().unwrap().role(ServiceRole::Kms).is_some());
        let next = a
            .advance(|f| {
                f.set_role(ServiceRole::Lb, AdmissionGeneration::new(1).unwrap());
                Ok(())
            })
            .unwrap();
        assert!(next.role(ServiceRole::Kms).is_some());
        assert!(next.role(ServiceRole::Lb).is_some());
        // and B follows A in turn
        assert!(b.load().unwrap().role(ServiceRole::Lb).is_some());
    });
    let f = card.load().unwrap();
    assert!(f.role(ServiceRole::Kms).is_some());
    assert!(f.role(ServiceRole::Lb).is_some());
}

#[test]
fn an_unrelated_record_after_open_does_not_refold_the_step_3_window() {
    // PRESERVE (/check-your-work on the S4c refold): the sync key reads only 0x8013 and 0x8050 frames. Another owner's
    // record (here a 0x8023 claim frame) landing between activation and create_initial must not refold the handle:
    // a refold there would read "MK without floors" and latch a card that is mid-activation
    let card = Card::new("unrelated");
    card.with(card.keys(), |j, s| {
        assert_eq!(s.load(), Err(FloorError::NotActivated));
        let a = activate(&*card.fks).unwrap();
        append_through(j, 0x8023, vec![0xa0]);
        let f = s.create_initial(&a).unwrap();
        assert_eq!(s.load().unwrap(), f);
    });
    assert!(card.load().is_ok());
}

#[test]
fn a_mode_record_landing_under_a_ready_handle_latches_it() {
    // DENY: a 0x8050 frame is in the sync key, so a handle and a restart agree: an undecodable one latches damaged,
    // and a decodable one written without its floor advance latches a mode rollback
    let (card, _) = Card::activated("mode-live");
    card.with(card.keys(), |j, s| {
        s.load().unwrap();
        append_through(j, DEVELOPMENT_MODE_RECORD, vec![0xa0]);
        let before = frames_of(j);
        let want = FloorError::Damaged("a 0x8050 mode record does not decode");
        assert_eq!(s.load(), Err(want.clone()));
        assert_eq!(s.advance(|_| Ok(())), Err(want));
        assert_eq!(frames_of(j), before);
    });
    let (card, _) = Card::activated("mode-live-alone");
    card.with(card.keys(), |j, s| {
        s.load().unwrap();
        append_through(
            j,
            DEVELOPMENT_MODE_RECORD,
            mode_rec::encode(&mode_rec_of(NodeMode::Development, 2)).unwrap(),
        );
        let want = FloorError::Rollback {
            field: FloorField::Mode,
        };
        assert_eq!(s.load(), Err(want));
    });
    assert_eq!(
        card.load(),
        Err(FloorError::Rollback {
            field: FloorField::Mode
        }),
        "a restart agrees"
    );
}

#[test]
fn a_stale_handle_advancing_without_a_load_keeps_the_other_handles_role() {
    // DENY + PRESERVE (/check-gaps on the S4c refold): A advances straight after B, with no load between, so only
    // advance's own sync stands between A's stale view and a record that drops B's role (a rollback at the next open)
    let (card, _) = Card::activated("two-handles-no-load");
    card.with(card.keys(), |j, a| {
        let b = second(j, card.keys());
        b.advance(|f| {
            f.set_role(ServiceRole::Kms, AdmissionGeneration::new(1).unwrap());
            Ok(())
        })
        .unwrap();
        let next = a
            .advance(|f| {
                f.set_role(ServiceRole::Lb, AdmissionGeneration::new(1).unwrap());
                Ok(())
            })
            .unwrap();
        assert!(next.role(ServiceRole::Kms).is_some());
    });
    let f = card.load().unwrap();
    assert!(f.role(ServiceRole::Kms).is_some());
    assert!(f.role(ServiceRole::Lb).is_some());
}

#[test]
fn an_older_record_landing_under_a_ready_handle_is_a_rollback() {
    // DENY (/check-security MED-1 on the S4c refold): a replayed older, validly sealed record lands while a handle is
    // open; the refold refuses it as a rollback, exactly as an open does, and latches without writing
    let (card, a) = Card::activated("rollback-live");
    card.with(card.keys(), |j, s| {
        let old = s.load().unwrap();
        s.advance(|f| {
            f.set_role(ServiceRole::Agent, AdmissionGeneration::new(5).unwrap());
            Ok(())
        })
        .unwrap();
        append_through(j, RECORD_TYPE, old.encode(&card.mac()).unwrap());
        let before = frames_of(j);
        let want = FloorError::Rollback {
            field: FloorField::RoleAdmission(ServiceRole::Agent),
        };
        assert_eq!(s.load(), Err(want.clone()));
        assert_eq!(s.advance(|_| Ok(())), Err(want.clone()));
        assert_eq!(s.create_initial(&a), Err(want));
        assert_eq!(frames_of(j), before);
    });
}

#[test]
fn a_record_landing_under_a_ready_handle_that_fails_the_checks_latches_advance() {
    // DENY: a Ready handle; a record naming another MK lands in the journal; the next advance refolds, latches and
    // writes nothing
    let (card, _) = Card::activated("ready-foreign");
    let other = Card::new("ready-foreign-b");
    let b = activate(&*other.fks).unwrap();
    card.with(card.keys(), |j, s| {
        s.load().unwrap();
        let foreign =
            IdentityFloors::initial(NodeId::from_bytes(b.node_id).unwrap(), b.fingerprint)
                .encode(&card.mac())
                .unwrap();
        append_through(j, RECORD_TYPE, foreign);
        let before = frames_of(j);
        let want = FloorError::Damaged("a floors record does not name the current MK");
        assert_eq!(
            s.advance(|f| {
                f.set_role(ServiceRole::Lb, AdmissionGeneration::new(1).unwrap());
                Ok(())
            }),
            Err(want.clone())
        );
        assert_eq!(s.load(), Err(want));
        assert_eq!(frames_of(j), before);
    });
}

#[test]
fn a_behind_handle_on_a_read_only_journal_is_unavailable_not_latched() {
    // /check-your-plan M3: another record owner's I/O failure turns the shared journal read-only; a handle that is
    // behind answers Unavailable and keeps its state, and once the journal is writable again it follows the record
    let (card, _) = Card::activated("ro-behind");
    card.with(card.keys(), |j, a| {
        let b = second(j, card.keys());
        b.advance(|f| {
            f.set_role(ServiceRole::Kms, AdmissionGeneration::new(1).unwrap());
            Ok(())
        })
        .unwrap();
        j.lock().unwrap().force_read_only = true;
        assert_eq!(a.load(), Err(FloorError::Unavailable));
        assert_eq!(a.advance(|_| Ok(())), Err(FloorError::Unavailable));
        j.lock().unwrap().force_read_only = false;
        assert!(a.load().unwrap().role(ServiceRole::Kms).is_some());
    });
}

#[test]
fn an_mk_swapped_under_an_open_handle_latches_advance() {
    // DENY (nv-stx3's review of #641): the key store's MK changes while the handle is open
    let (card, _) = Card::activated("live-swap");
    let other = Card::new("live-swap-other");
    activate(&*other.fks).unwrap();
    card.with(card.keys(), |j, s| {
        // PRESERVE: before the swap an advance is durable
        let f = s
            .advance(|f| {
                f.set_role(ServiceRole::Kms, AdmissionGeneration::new(1).unwrap());
                Ok(())
            })
            .unwrap();
        assert!(f.role(ServiceRole::Kms).is_some());
        // the swap: another card's MK file (0600, copied with its mode) over this card's MK, read per call
        fs::copy(
            nv_stx_identity::keystore::key_path(&other.fks, MK_KEY_NAME),
            nv_stx_identity::keystore::key_path(&card.fks, MK_KEY_NAME),
        )
        .unwrap();
        let before = frames_of(j);
        let swapped = FloorError::Damaged("the key store's MK is not the one the floors name");
        assert_eq!(
            s.advance(|f| {
                f.set_role(ServiceRole::Lb, AdmissionGeneration::new(1).unwrap());
                Ok(())
            }),
            Err(swapped.clone())
        );
        // latched: every later call answers the same error and nothing is written
        assert_eq!(s.load(), Err(swapped.clone()));
        assert_eq!(s.advance(|_| Ok(())), Err(swapped));
        assert_eq!(frames_of(j), before);
    });
}

// ---- CT-DEP-86: the 0x8013 fold owner (SEAM-19 0.44; plan §8.10.2) ----

/// Every file of the card's journal directory and its `audit/` directory, the lock aside.
fn journal_files(card: &Card) -> Vec<(String, Vec<u8>)> {
    let jdir = card.jdir();
    let mut v = Vec::new();
    for dir in [jdir.clone(), crate::journal::store::audit_dir_of(&jdir)] {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for e in rd {
            let p = e.unwrap().path();
            if p.file_name().unwrap() != "journal.lock" {
                v.push((p.to_string_lossy().into_owned(), fs::read(&p).unwrap()));
            }
        }
    }
    v.sort();
    v
}

fn floors_frames(st: &Store) -> Vec<Frame> {
    st.frames()
        .iter()
        .filter(|f| f.record_type == RECORD_TYPE)
        .cloned()
        .collect()
}

/// V1 (CT-DEP-86, G1/G2). DENY: a journal whose last `0x8013` lowers a floor (the trust-bundle generation, a role's
/// admission generation, or an older record replayed) is refused by `check`, both directories unchanged, writable.
#[test]
fn ct_dep_86_a_floors_fold_never_lowers_a_floor() {
    type Lower = fn(&mut IdentityFloors);
    let cases: [(&str, Lower); 2] = [
        ("trust bundle generation", |f| {
            f.trust_bundle_generation = Some(TrustBundleGeneration::new(2).unwrap());
        }),
        ("role admission", |f| {
            f.set_role(ServiceRole::Storage, AdmissionGeneration::new(1).unwrap());
        }),
    ];
    for (what, lower) in cases {
        let (card, _) = Card::activated("v1-floors");
        let high = card.with(card.keys(), |_, s| {
            s.advance(|f| {
                f.trust_bundle_generation = Some(TrustBundleGeneration::new(3).unwrap());
                f.set_role(ServiceRole::Storage, AdmissionGeneration::new(2).unwrap());
                Ok(())
            })
            .unwrap()
        });
        let mut low = high.clone();
        lower(&mut low);
        card.raw_append(RECORD_TYPE, low.encode(&card.mac()).unwrap());
        let before = journal_files(&card);
        let mut st = Store::open_settled(&card.jdir(), NODE).unwrap();
        let r = st.compact(&[&IdentityFloorsFold::new(card.keys())]);
        assert!(matches!(r, Err(PersistError::Invalid)), "{what}: {r:?}");
        assert_eq!(journal_files(&card), before, "{what}: nothing written");
        assert!(st.read_only().is_none(), "{what}: writable");
    }
    // an older, validly sealed record replayed after a newer one
    let (card, _) = Card::activated("v1-old");
    let old = card.load().unwrap();
    card.with(card.keys(), |_, s| {
        s.advance(|f| {
            f.set_role(ServiceRole::Agent, AdmissionGeneration::new(5).unwrap());
            Ok(())
        })
        .unwrap();
    });
    card.raw_append(RECORD_TYPE, old.encode(&card.mac()).unwrap());
    let before = journal_files(&card);
    let mut st = Store::open_settled(&card.jdir(), NODE).unwrap();
    let r = st.compact(&[&IdentityFloorsFold::new(card.keys())]);
    assert!(matches!(r, Err(PersistError::Invalid)), "replay: {r:?}");
    assert_eq!(journal_files(&card), before);
}

/// V6 (CT-DEP-86, F2) and T15. PRESERVE: five `0x8013` frames fold to the last one, verbatim (type, version, seq,
/// payload); the floors a handle loads, and `last_folded_seq`, are equal before, after the compaction and after a
/// reopen.
#[test]
fn ct_dep_86_same_key_floors_fold_to_the_last() {
    let (card, _) = Card::activated("v6");
    card.with(card.keys(), |_, s| {
        for g in 2..=5u64 {
            s.advance(|f| {
                f.trust_bundle_generation = Some(TrustBundleGeneration::new(g).unwrap());
                Ok(())
            })
            .unwrap();
        }
    });
    let want = card.load().unwrap();
    let mut st = Store::open_settled(&card.jdir(), NODE).unwrap();
    let pre = floors_frames(&st);
    assert_eq!(pre.len(), 5, "harness: five floors frames");
    let seen = last_folded_seq(st.frames());
    st.compact(&[&IdentityFloorsFold::new(card.keys())])
        .unwrap()
        .expect("compacted");
    let after = floors_frames(&st);
    assert_eq!(after.len(), 1);
    let last = pre.last().unwrap();
    assert_eq!(
        (
            after[0].record_type,
            after[0].payload_version,
            after[0].seq,
            &after[0].payload
        ),
        (
            last.record_type,
            last.payload_version,
            last.seq,
            &last.payload
        )
    );
    assert_eq!(last_folded_seq(st.frames()), seen);
    drop(st);
    assert_eq!(card.load().unwrap(), want, "after a reopen");
    card.with(card.keys(), |j, s| {
        assert_eq!(last_folded_seq(j.lock().unwrap().store.frames()), seen);
        assert_eq!(s.load().unwrap(), want);
    });
}

/// DENY (WP-D0-11 (d)): a first enable whose audit record the journal refuses writes neither it nor the floors (one
/// batch), and the start never reaches READY: the refusal is `Unavailable` (exit 70), and the restart refold finds the
/// step-3 crash window (MK without floors), which refuses the start too, never a fresh node.
#[test]
fn a_refused_core_enable_audit_record_writes_no_floors_either() {
    use crate::journal::store::AUDIT_RECORD;
    use nv_stx_journal::frame::MAX_PAYLOAD;

    let card = Card::new("core-audit-refused");
    card.with(card.keys(), |j, s| {
        let a = activate(&*card.fks).unwrap();
        let before = frames_of(j);
        // the store refuses the whole batch before any byte: one over-long audit payload
        let refused = (AUDIT_RECORD, 1, vec![0u8; MAX_PAYLOAD + 1]);
        assert_eq!(
            s.create_initial_with(&a, &[refused]),
            Err(FloorError::Unavailable)
        );
        assert_eq!(frames_of(j), before, "nothing half-written");
        assert_eq!(s.load(), Err(FloorError::NotActivated));
    });
    assert_eq!(
        card.load(),
        Err(FloorError::Damaged("an MK exists without identity floors"))
    );
    // the exit status of that refusal: 70, never READY
    assert_eq!(
        crate::mgmt::identity::IdentityError::Floors(FloorError::Unavailable).exit_code(),
        nv_stx_runtime::exit::INTERNAL
    );
}

// ---- S5.5 1b: the requalification (0x8050 v2) batch rules (nv-stx3's v2 ruling of 15 November 2026)

/// A complete requalification at `rotated` key epoch: production at the disable's epoch 3.
fn requalify_rec(rotated: u64) -> DevelopmentModeRecord {
    use nv_stx_config::devmode::{FreshAdmission, Requalification};
    DevelopmentModeRecord {
        mode: NodeMode::Production,
        development_epoch: DevelopmentEpoch::new(3).unwrap(),
        actor_uid: 0,
        actor_tty: None,
        requalification: Some(Requalification {
            dev_artifacts_removed: true,
            verified_core_restored: true,
            verified_providers_and_config_restored: true,
            state_sanitized_or_reprovisioned: true,
            rotated_key_epoch: KeyEpoch::new(rotated).unwrap(),
            fresh_admission: Some(FreshAdmission {
                admission_id: [0x5a; 16],
                issued_at_ms: 1,
                decision_sha256: [0xa5; 32],
            }),
        }),
    }
}

fn frame_at(seq: u64, record_type: u16, flags: u16) -> Frame {
    Frame {
        flags,
        seq,
        record_type,
        payload_version: 1,
        payload: Vec::new(),
    }
}

fn key_epoch(n: u64) -> KeyEpoch {
    KeyEpoch::new(n).unwrap()
}

/// The disable's batch (floors 9, ProductionIneligible 10, audit 11) and the requalification's (floors 19, v2 20, audit
/// 21), floors at key epochs 1 and 2.
type History = (
    Vec<Frame>,
    Vec<(u64, DevelopmentModeRecord)>,
    Vec<(u64, KeyEpoch)>,
);

fn requalify_history() -> History {
    use nv_stx_journal::frame::FLAG_BATCH_START;
    let audit = crate::journal::store::AUDIT_RECORD;
    let frames = vec![
        frame_at(9, RECORD_TYPE, FLAG_BATCH_START),
        frame_at(10, DEVELOPMENT_MODE_RECORD, 0),
        frame_at(11, audit, FLAG_BATCH_END),
        frame_at(19, RECORD_TYPE, FLAG_BATCH_START),
        frame_at(20, DEVELOPMENT_MODE_RECORD, 0),
        frame_at(21, audit, FLAG_BATCH_END),
    ];
    let records = vec![
        (10, mode_rec_of(NodeMode::ProductionIneligible, 3)),
        (20, requalify_rec(2)),
    ];
    (frames, records, vec![(9, key_epoch(1)), (19, key_epoch(2))])
}

/// A `0x8002` snapshot tombstone of the floors family over `first..=last`, at its last seq.
fn floors_tombstone(first: u64, last: u64) -> Frame {
    use nv_stx_journal::frame::{FLAG_SNAPSHOT, FLAG_TOMBSTONE};
    Frame {
        flags: FLAG_SNAPSHOT | FLAG_TOMBSTONE,
        seq: last,
        record_type: tombstone::RECORD_TYPE,
        payload_version: tombstone::PAYLOAD_VERSION,
        payload: tombstone::encode(&tombstone::Tombstone {
            family: RECORD_TYPE,
            first_seq: first,
            last_seq: last,
            dropped: 2,
        }),
    }
}

/// ALLOW: the requalification sits in the batch of its floors, at their key epoch, above the disable's.
/// DENY: every batch rule broken alone is damage.
#[test]
fn the_requalification_batch_rules_hold_and_each_break_is_damage() {
    let (frames, records, epochs) = requalify_history();
    assert_eq!(
        check_requalifications(&frames, &records, &epochs, key_epoch(2)),
        Ok(())
    );
    let damaged = |m: &'static str| Err(FloorError::Damaged(m));
    // the batch's floors at another key epoch
    assert_eq!(
        check_requalifications(
            &frames,
            &records,
            &[(9, key_epoch(1)), (19, key_epoch(3))],
            key_epoch(3)
        ),
        damaged("a requalification's rotated_key_epoch is not its batch's key_epoch")
    );
    // no rotation since the disable
    assert_eq!(
        check_requalifications(
            &frames,
            &records,
            &[(9, key_epoch(2)), (19, key_epoch(2))],
            key_epoch(2)
        ),
        damaged("a requalification's credentials were not rotated since the disable")
    );
    // above the floors
    assert_eq!(
        check_requalifications(&frames, &records, &epochs, key_epoch(1)),
        damaged("a requalification's rotated_key_epoch is above the identity floors")
    );
    let not_in_batch = damaged("a 0x8050 record is not in the batch of its 0x8013 floors");
    // the floors at seq - 1 end their own batch
    let mut f = frames.clone();
    f[3].flags |= FLAG_BATCH_END;
    assert_eq!(
        check_requalifications(&f, &records, &epochs, key_epoch(2)),
        not_in_batch,
        "batch_end on the floors"
    );
    // another record type at seq - 1
    let mut f = frames.clone();
    f[3].record_type = crate::journal::store::AUDIT_RECORD;
    assert_eq!(
        check_requalifications(&f, &records, &epochs, key_epoch(2)),
        not_in_batch,
        "another type at seq - 1"
    );
    // a lost frame: nothing at seq - 1 and no tombstone covering it
    let mut f = frames.clone();
    f.remove(3);
    assert_eq!(
        check_requalifications(&f, &records, &epochs, key_epoch(2)),
        not_in_batch,
        "a gap with no compaction evidence"
    );
    // a tombstone of another family does not cover it
    let mut t = floors_tombstone(1, 19);
    t.payload = tombstone::encode(&tombstone::Tombstone {
        family: DEVELOPMENT_MODE_RECORD,
        first_seq: 1,
        last_seq: 19,
        dropped: 2,
    });
    f.push(t);
    assert_eq!(
        check_requalifications(&f, &records, &epochs, key_epoch(2)),
        not_in_batch,
        "another family's tombstone"
    );
}

/// ALLOW (compaction-safe form): both floors frames compacted, a floors tombstone over their seqs; only what survives
/// is checked. DENY: the rotated epoch above the surviving floors.
#[test]
fn a_compacted_requalification_checks_what_survives() {
    let (frames, records, _) = requalify_history();
    let mut f: Vec<Frame> = frames
        .into_iter()
        .filter(|x| x.record_type != RECORD_TYPE)
        .collect();
    f.push(floors_tombstone(9, 19));
    assert_eq!(
        check_requalifications(&f, &records, &[], key_epoch(2)),
        Ok(())
    );
    assert_eq!(
        check_requalifications(&f, &records, &[], key_epoch(1)),
        Err(FloorError::Damaged(
            "a requalification's rotated_key_epoch is above the identity floors"
        ))
    );
}

/// DENY on a real journal (the node of today, before the MK recovery rotation, slice 2): a complete requalification
/// after a disable is refused before any write, both at the floors' key epoch (not rotated since the disable) and at
/// any other (not the floors' key epoch). A v2 record off its step and a v1 record to Production are rollbacks.
#[test]
fn a_requalification_without_a_rotation_writes_nothing() {
    use NodeMode::{Development, Disabling, ProductionIneligible};
    let (card, _) = Card::activated("requalify-unrotated");
    let rollback = Err(ModeWriteError::Floors(FloorError::Rollback {
        field: FloorField::DevelopmentEpoch,
    }));
    card.with(card.keys(), |j, s| {
        s.advance_mode(&mode_rec_of(Development, 2), &[]).unwrap();
        s.advance_mode(&mode_rec_of(Disabling, 3), &[]).unwrap();
        // a v2 record from Disabling: off its step
        assert_eq!(s.advance_mode(&requalify_rec(1), &[]), rollback);
        s.advance_mode(&mode_rec_of(ProductionIneligible, 3), &[])
            .unwrap();
        let before = frames_of(j);
        assert_eq!(
            s.advance_mode(&requalify_rec(1), &[]),
            Err(ModeWriteError::Requalification(
                "the credentials were not rotated since the disable"
            ))
        );
        assert_eq!(
            s.advance_mode(&requalify_rec(2), &[]),
            Err(ModeWriteError::Requalification(
                "rotated_key_epoch is not the identity floors' key_epoch"
            ))
        );
        // DENY (CT-DEP-18): a v1 record to Production, at the same or a higher epoch
        assert_eq!(
            s.advance_mode(&mode_rec_of(NodeMode::Production, 3), &[]),
            rollback
        );
        assert_eq!(
            s.advance_mode(&mode_rec_of(NodeMode::Production, 4), &[]),
            rollback
        );
        assert_eq!(
            frames_of(j),
            before,
            "a refused requalification writes nothing"
        );
        assert_eq!(s.load().unwrap().mode, ProductionIneligible);
    });
}

/// DENY at the reader: a v2 record appended by hand after the disable, with a floors record at Production written in
/// its own batch before it, latches the reader damaged; it never reads as Production.
#[test]
fn a_hand_written_requalification_is_damage_at_open() {
    use NodeMode::{Development, Disabling, ProductionIneligible};
    let (card, _) = Card::activated("requalify-by-hand");
    card.with(card.keys(), |_, s| {
        s.advance_mode(&mode_rec_of(Development, 2), &[]).unwrap();
        s.advance_mode(&mode_rec_of(Disabling, 3), &[]).unwrap();
        s.advance_mode(&mode_rec_of(ProductionIneligible, 3), &[])
            .unwrap();
    });
    let mut f = card.load().unwrap();
    f.mode = NodeMode::Production;
    card.raw_append(RECORD_TYPE, f.encode(&card.mac()).unwrap());
    let rec = requalify_rec(f.key_epoch.get());
    card.raw_append_v(
        DEVELOPMENT_MODE_RECORD,
        rec.payload_version(),
        mode_rec::encode(&rec).unwrap(),
    );
    assert_eq!(
        card.load(),
        Err(FloorError::Damaged(
            "a 0x8050 record is not in the batch of its 0x8013 floors"
        ))
    );
}

/// The batch order the requalification rules read (nv-stx3's v2 ruling, a pin): `advance_mode` writes the floors, then
/// the mode record, then `also`, as one batch: the floors open it and only the last frame ends it.
#[test]
fn advance_mode_writes_floors_then_mode_record_then_audit_in_one_batch() {
    use nv_stx_journal::frame::FLAG_BATCH_START;
    let (card, _) = Card::activated("mode-batch-order");
    card.with(card.keys(), |j, s| {
        use crate::devmode::audit::{self, DevEvent, Peer};
        let peer = Peer {
            uid: 0,
            gid: 0,
            pid: 1,
        };
        let epoch = DevelopmentEpoch::new(2).unwrap();
        let audit = audit::record(NODE, 1, peer, DevEvent::Enabled { epoch }).unwrap();
        s.advance_mode(&mode_rec_of(NodeMode::Development, 2), &[audit])
            .unwrap();
        let g = j.lock().unwrap();
        let frames = g.store.frames();
        let tail = &frames[frames.len() - 3..];
        assert_eq!(
            tail.iter().map(|f| f.record_type).collect::<Vec<_>>(),
            vec![
                RECORD_TYPE,
                DEVELOPMENT_MODE_RECORD,
                crate::journal::store::AUDIT_RECORD
            ]
        );
        assert_eq!(
            tail[0].flags & (FLAG_BATCH_START | FLAG_BATCH_END),
            FLAG_BATCH_START
        );
        assert_eq!(tail[1].flags & (FLAG_BATCH_START | FLAG_BATCH_END), 0);
        assert_eq!(tail[2].flags & FLAG_BATCH_END, FLAG_BATCH_END);
        assert_eq!(
            tail[1].seq,
            tail[0].seq + 1,
            "the mode record follows its floors"
        );
    });
}

// ---- S5.5 slice 2: the MK recovery rotation (SEAM-13 §3.5; the SEAM-17/-19 co-owner's Q1-Q3 rulings and nv-stx's
// must-haves of 15 November 2026)

const ROOT: crate::devmode::audit::Peer = crate::devmode::audit::Peer {
    uid: 0,
    gid: 0,
    pid: 1,
};

/// The rotation's audit record.
fn rotated_audit() -> (u16, u16, Vec<u8>) {
    crate::devmode::audit::record(NODE, 1, ROOT, crate::devmode::audit::DevEvent::MkRotated)
        .unwrap()
}

/// Development, disabling and production-ineligible at epoch 3 (the disable's batch floors at key epoch 1). Also the
/// console renew's real-floors test's way to a production-ineligible node.
pub(crate) fn ineligible(s: &JournalFloorStore) {
    use NodeMode::{Development, Disabling, ProductionIneligible};
    s.advance_mode(&mode_rec_of(Development, 2), &[]).unwrap();
    s.advance_mode(&mode_rec_of(Disabling, 3), &[]).unwrap();
    s.advance_mode(&mode_rec_of(ProductionIneligible, 3), &[])
        .unwrap();
}

fn mk_spki_of(card: &Card, name: &str) -> Option<Vec<u8>> {
    card.fks.public_key_spki(name).ok()
}

fn count(st: &Store, ty: u16) -> usize {
    st.frames().iter().filter(|f| f.record_type == ty).count()
}

/// A rotation built and signed outside the store (a crash window or a hand-made journal): stages a new key under
/// [`MK_STAGING_KEY_NAME`] and returns the `0x8010` and `0x8013` payloads, with `edit` applied to the record before
/// it is signed. Nothing is written.
fn staged_rotation(card: &Card, edit: impl FnOnce(&mut NodeIdentityRef)) -> (Vec<u8>, Vec<u8>) {
    let st = Store::open_settled(&card.jdir(), NODE).unwrap();
    let history = floors_frames(&st);
    drop(st);
    let current = card.load().unwrap();
    let digest =
        node_ref::history_digest(history.iter().map(|f| (f.seq, f.payload.as_slice()))).unwrap();
    let new_spki = card.fks.generate(MK_STAGING_KEY_NAME).unwrap();
    let new_key = *card
        .fks
        .derive_secret(MK_STAGING_KEY_NAME, MAC_KEY_INFO)
        .unwrap();
    let prior = history.last().unwrap().payload.clone();
    let input = RotationInput {
        current: &current,
        prior_bytes: &prior,
        old_key: &card.mac(),
        history: digest,
        new_spki: &new_spki,
        new_key: &new_key,
        issued_at_ms: 9,
    };
    let (_, floors_bytes, mut rec) = rotation_batch(&input, |_| Ok(())).unwrap();
    edit(&mut rec);
    let rec_bytes = rec.sign(&*card.fks, MK_STAGING_KEY_NAME).unwrap();
    (rec_bytes, floors_bytes)
}

/// ALLOW, the real-node path of the store: on a production-ineligible card the rotation writes 0x8010, 0x8013 and the
/// audit record as one Recovery-class batch (in that order), the new MK replaces the old one, the floors are at key
/// epoch 2 under the new fingerprint, a restart folds them, the key epoch at the disable is still read (1), and the
/// requalification at the rotated epoch is accepted and reads Production after a restart.
#[test]
fn a_recovery_rotation_then_requalification_reaches_production_across_restarts() {
    use nv_stx_journal::frame::FLAG_BATCH_START;
    let (card, a) = Card::activated("rotate-ok");
    let old_spki = mk_spki_of(&card, MK_KEY_NAME).unwrap();
    let rotated = card.with(card.keys(), |j, s| {
        ineligible(s);
        let f = s.rotate_mk_recovery(5, &[rotated_audit()]).unwrap();
        let g = j.lock().unwrap();
        let frames = g.store.frames();
        let tail = &frames[frames.len() - 3..];
        assert_eq!(
            tail.iter().map(|f| f.record_type).collect::<Vec<_>>(),
            vec![
                node_ref::RECORD_TYPE,
                RECORD_TYPE,
                crate::journal::store::AUDIT_RECORD
            ],
            "Q3: 0x8010, 0x8013, 0x0100"
        );
        assert_eq!(tail[0].flags & FLAG_BATCH_START, FLAG_BATCH_START);
        assert_eq!(tail[2].flags & FLAG_BATCH_END, FLAG_BATCH_END);
        assert_eq!(tail[1].seq, tail[0].seq + 1);
        f
    });
    let new_spki = mk_spki_of(&card, MK_KEY_NAME).unwrap();
    assert_ne!(new_spki, old_spki, "the old MK is destroyed");
    assert!(mk_spki_of(&card, MK_STAGING_KEY_NAME).is_none());
    assert_eq!(rotated.key_epoch, key_epoch(2));
    assert_eq!(
        rotated.mk_fingerprint,
        NodeFingerprint::compute(&a.node_id, &new_spki).unwrap()
    );
    assert_eq!(rotated.mode, NodeMode::ProductionIneligible);
    // a restart folds the rotated history
    assert_eq!(card.load().unwrap(), rotated);
    card.with(card.keys(), |_, s| {
        assert_eq!(s.last_mode_batch_key_epoch(), Ok(Some(key_epoch(1))));
        s.advance_mode(&requalify_rec(2), &[]).unwrap();
    });
    let f = card.load().unwrap();
    assert_eq!((f.mode, f.key_epoch), (NodeMode::Production, key_epoch(2)));
}

/// DENY: a rotation outside ProductionIneligible (in Production, in Development) is refused before any key or record
/// is made.
#[test]
fn a_rotation_outside_production_ineligible_writes_nothing() {
    let (card, _) = Card::activated("rotate-not-pi");
    let mk = mk_spki_of(&card, MK_KEY_NAME);
    card.with(card.keys(), |j, s| {
        let before = frames_of(j);
        let refused = Err(ModeWriteError::Rotation(
            "an MK recovery rotation needs a ProductionIneligible node",
        ));
        assert_eq!(s.rotate_mk_recovery(5, &[rotated_audit()]), refused);
        s.advance_mode(&mode_rec_of(NodeMode::Development, 2), &[])
            .unwrap();
        let before_dev = frames_of(j);
        assert_eq!(s.rotate_mk_recovery(5, &[rotated_audit()]), refused);
        assert_eq!(frames_of(j), before_dev);
        assert!(before < before_dev);
    });
    assert_eq!(mk_spki_of(&card, MK_KEY_NAME), mk);
    assert!(mk_spki_of(&card, MK_STAGING_KEY_NAME).is_none());
}

/// nv-stx's must-have 2, at the writer. ALLOW: the carried floors are the last record, which is the fold of the whole
/// history. DENY: an older record that also verifies under the old MK; new floors that lower a floor.
#[test]
fn the_rotation_batch_carries_the_whole_history_fold_and_never_lowers_a_floor() {
    let (card, _) = Card::activated("rotate-must-have-2");
    card.with(card.keys(), |_, s| {
        s.advance(|f| {
            f.trust_bundle_generation = Some(TrustBundleGeneration::new(4).unwrap());
            Ok(())
        })
        .unwrap();
        ineligible(s);
    });
    let st = Store::open_settled(&card.jdir(), NODE).unwrap();
    let history = floors_frames(&st);
    drop(st);
    let current = card.load().unwrap();
    let new_spki = card.fks.generate(MK_STAGING_KEY_NAME).unwrap();
    let new_key = *card
        .fks
        .derive_secret(MK_STAGING_KEY_NAME, MAC_KEY_INFO)
        .unwrap();
    let digest =
        node_ref::history_digest(history.iter().map(|f| (f.seq, f.payload.as_slice()))).unwrap();
    let old_key = card.mac();
    let last = history.last().unwrap().payload.clone();
    let first = history.first().unwrap().payload.clone();
    let base = RotationInput {
        current: &current,
        prior_bytes: &last,
        old_key: &old_key,
        history: digest,
        new_spki: &new_spki,
        new_key: &new_key,
        issued_at_ms: 1,
    };
    let (next, _, rec) = rotation_batch(&base, |_| Ok(())).unwrap();
    assert_eq!(next.key_epoch, key_epoch(2));
    assert_eq!(rec.prior.unwrap().prior_floors, last);
    // DENY: the first record (validly MAC'd under the old MK, but not the fold of the history)
    let older = RotationInput {
        prior_bytes: &first,
        ..base
    };
    assert_eq!(
        rotation_batch(&older, |_| Ok(())).map(|_| ()),
        Err(FloorError::Damaged(
            "the carried floors are not the fold of the whole history"
        ))
    );
    // DENY: new floors that lower the trust-bundle floor
    assert_eq!(
        rotation_batch(&base, |f| {
            f.trust_bundle_generation = Some(TrustBundleGeneration::new(3).unwrap());
            Ok(())
        })
        .map(|_| ()),
        Err(FloorError::Rollback {
            field: FloorField::TrustBundleGeneration
        })
    );
}

/// Crash window 1 (Q3): the batch was durable, the replace did not happen. The reader refuses (the record names
/// another MK); the start's settle promotes the staged key, destroying the old MK, and the floors then fold at key
/// epoch 2. Crash window 2: a staged key with no durable batch is an orphan: destroyed, the old MK and floors stand.
#[test]
fn both_crash_windows_are_settled_at_start() {
    // window 1
    let (card, _) = Card::activated("rotate-crash-durable");
    card.with(card.keys(), |_, s| ineligible(s));
    let (rec, floors_bytes) = staged_rotation(&card, |_| {});
    let staged = mk_spki_of(&card, MK_STAGING_KEY_NAME).unwrap();
    {
        let mut st = Store::open_settled(&card.jdir(), NODE).unwrap();
        st.append::<crate::journal::store::RecoveryAction>(&[
            (node_ref::RECORD_TYPE, node_ref::PAYLOAD_VERSION, rec),
            (RECORD_TYPE, PAYLOAD_VERSION, floors_bytes),
            rotated_audit(),
        ])
        .unwrap();
    }
    assert_eq!(
        card.load(),
        Err(FloorError::Damaged(
            "the 0x8010 record does not name the current MK"
        )),
        "without the settle the reader refuses"
    );
    let st = Store::open_settled(&card.jdir(), NODE).unwrap();
    assert_eq!(
        settle_staged_mk(st.frames(), &card.keys()),
        Ok(Settled::Promoted)
    );
    assert_eq!(mk_spki_of(&card, MK_KEY_NAME), Some(staged));
    assert!(mk_spki_of(&card, MK_STAGING_KEY_NAME).is_none());
    // idempotent: a second start has nothing to settle
    assert_eq!(
        settle_staged_mk(st.frames(), &card.keys()),
        Ok(Settled::Nothing)
    );
    drop(st);
    assert_eq!(card.load().unwrap().key_epoch, key_epoch(2));

    // window 2
    let (card, _) = Card::activated("rotate-crash-orphan");
    card.with(card.keys(), |_, s| ineligible(s));
    let old = mk_spki_of(&card, MK_KEY_NAME);
    let want = card.load().unwrap();
    let _ = staged_rotation(&card, |_| {});
    let st = Store::open_settled(&card.jdir(), NODE).unwrap();
    assert_eq!(
        settle_staged_mk(st.frames(), &card.keys()),
        Ok(Settled::Discarded)
    );
    drop(st);
    assert_eq!(mk_spki_of(&card, MK_KEY_NAME), old);
    assert!(mk_spki_of(&card, MK_STAGING_KEY_NAME).is_none());
    assert_eq!(card.load().unwrap(), want);
}

/// A failed write of the rotation batch is outcome-unknown: the handle latches and the staged key is kept; the next
/// start decides from the journal (nothing durable: the orphan is destroyed, the old MK stands).
#[test]
fn a_failed_rotation_write_latches_and_the_start_decides() {
    let (card, _) = Card::activated("rotate-io");
    let old = mk_spki_of(&card, MK_KEY_NAME);
    card.with(card.keys(), |j, s| {
        ineligible(s);
        j.lock().unwrap().fail_next = true;
        assert!(matches!(
            s.rotate_mk_recovery(5, &[rotated_audit()]),
            Err(ModeWriteError::Journal(_))
        ));
        assert_eq!(s.load(), Err(FloorError::OutcomeUnknown));
    });
    assert!(mk_spki_of(&card, MK_STAGING_KEY_NAME).is_some());
    let st = Store::open_settled(&card.jdir(), NODE).unwrap();
    assert_eq!(
        settle_staged_mk(st.frames(), &card.keys()),
        Ok(Settled::Discarded)
    );
    drop(st);
    assert_eq!(mk_spki_of(&card, MK_KEY_NAME), old);
    assert_eq!(card.load().unwrap().key_epoch, key_epoch(1));
}

/// DENY at the reader (every case written by hand under the new MK, then the key promoted as a start would):
/// a rotation whose history digest is not the journal's; one carrying an older record than the last; one not followed
/// by its floors; floors after it that lower a floor.
#[test]
fn a_rotated_history_that_breaks_the_fold_is_damage() {
    type Case = (
        &'static str,
        fn(&mut NodeIdentityRef),
        bool,
        Option<fn(&mut IdentityFloors)>,
        FloorError,
    );
    let cases: [Case; 4] = [
        (
            "digest",
            |r| r.prior.as_mut().unwrap().prior_history_sha256 = [0xEE; 32],
            true,
            None,
            FloorError::Damaged(
                "the floors before the rotation are not the history the rotation signed",
            ),
        ),
        (
            "older carried",
            |_| {},
            true,
            None,
            FloorError::Damaged("the last floors before the rotation are not the carried floors"),
        ),
        (
            "no floors",
            |_| {},
            false,
            None,
            FloorError::Damaged("a rotation record is not followed by its floors"),
        ),
        (
            "lowered after",
            |_| {},
            true,
            Some(|f| {
                f.trust_bundle_generation = Some(TrustBundleGeneration::new(1).unwrap());
            }),
            FloorError::Rollback {
                field: FloorField::TrustBundleGeneration,
            },
        ),
    ];
    for (what, edit, with_floors, after, want) in cases {
        let (card, _) = Card::activated("rotate-deny");
        card.with(card.keys(), |_, s| {
            s.advance(|f| {
                f.trust_bundle_generation = Some(TrustBundleGeneration::new(4).unwrap());
                Ok(())
            })
            .unwrap();
            ineligible(s);
        });
        let first = {
            let st = Store::open_settled(&card.jdir(), NODE).unwrap();
            floors_frames(&st).first().unwrap().payload.clone()
        };
        let older = what == "older carried";
        let (rec, floors_bytes) = staged_rotation(&card, |r| {
            edit(r);
            if older {
                // the first record names the same node, epoch and MK, so the record itself is well formed
                let mut p = IdentityFloors::decode(&first, 1, &card.mac()).unwrap();
                p.mode = NodeMode::ProductionIneligible;
                r.prior.as_mut().unwrap().prior_floors = first.clone();
            }
        });
        let new_key = *card
            .fks
            .derive_secret(MK_STAGING_KEY_NAME, MAC_KEY_INFO)
            .unwrap();
        {
            let mut st = Store::open_settled(&card.jdir(), NODE).unwrap();
            st.append_batch(&[(node_ref::RECORD_TYPE, node_ref::PAYLOAD_VERSION, rec)])
                .unwrap();
            if with_floors {
                st.append_batch(&[(RECORD_TYPE, PAYLOAD_VERSION, floors_bytes.clone())])
                    .unwrap();
            } else {
                st.append_batch(&[(0x8023, 1, vec![0])]).unwrap();
            }
            if let Some(lower) = after {
                let mut f = IdentityFloors::decode(&floors_bytes, 1, &new_key).unwrap();
                lower(&mut f);
                st.append_batch(&[(RECORD_TYPE, PAYLOAD_VERSION, f.encode(&new_key).unwrap())])
                    .unwrap();
            }
        }
        card.fks.replace(MK_STAGING_KEY_NAME, MK_KEY_NAME).unwrap();
        assert_eq!(card.load(), Err(want), "{what}");
    }
}

/// The co-owner's Q2 test and M1: rotate, compact, restart: the floors read at key epoch 2 (the pre-rotation history
/// is gone, a tombstone covers it), the key epoch at the disable comes from the rotation record, the requalification
/// is accepted, and after a second compaction and restart the node reads Production.
#[test]
fn rotate_compact_restart_requalify_compact_restart_reads_production() {
    let (card, _) = Card::activated("rotate-compact");
    card.with(card.keys(), |_, s| {
        ineligible(s);
        s.rotate_mk_recovery(5, &[rotated_audit()]).unwrap();
    });
    let want = card.load().unwrap();
    {
        let mut st = Store::open_settled(&card.jdir(), NODE).unwrap();
        assert!(count(&st, RECORD_TYPE) > 1, "harness: a history to fold");
        st.compact(&[&IdentityFloorsFold::new(card.keys())])
            .unwrap()
            .expect("compacted");
        assert_eq!(count(&st, RECORD_TYPE), 1);
        assert_eq!(count(&st, node_ref::RECORD_TYPE), 1);
    }
    assert_eq!(
        card.load().unwrap(),
        want,
        "rotated floors after compaction"
    );
    card.with(card.keys(), |_, s| {
        // M1: the disable batch's floors were compacted away; the rotation record carries the key epoch at disable
        assert_eq!(s.last_mode_batch_key_epoch(), Ok(Some(key_epoch(1))));
        s.advance_mode(&requalify_rec(2), &[]).unwrap();
    });
    {
        let mut st = Store::open_settled(&card.jdir(), NODE).unwrap();
        st.compact(&[&IdentityFloorsFold::new(card.keys())])
            .unwrap()
            .expect("compacted");
    }
    let f = card.load().unwrap();
    assert_eq!((f.mode, f.key_epoch), (NodeMode::Production, key_epoch(2)));
}
