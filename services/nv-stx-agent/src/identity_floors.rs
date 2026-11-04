//! The card's identity floors over the host journal (WP-D0-05 slice S1b): the agent's [`JournalFloorStore`], the
//! SEAM-13 §3.3 [`FloorStore`] on record `0x8013 IdentityFloors` (SEAM-19 §3.20; payload and rules
//! [`nv_stx_identity::floors`]).
//!
//! - **One journal, borrowed.** The store is a cloneable handle over the agent's one host journal, shared with the
//!   other record owners (the `bootstrap_store::Journal` trait); it never opens a second `Store`. Lock order is the
//!   handle's state, then the journal; a poisoned lock is `Unavailable`.
//! - **The fold at open.** Every `0x8013` record, in seq order:
//!   - decodes and verifies its `floor_mac` under the key derived from the current `MK` (SEAM-13 §3.5 item 3);
//!   - names the current `MK`: `NodeFingerprint(record.node_id, MK)` equals its `mk_fingerprint` (MK rotation is not
//!     in this slice, so every record names the current key);
//!   - passes `check_step` against the record before it, so a replayed or appended older record is a rollback.
//!
//!   The last record must then agree with the mode record (`check_mode`). No `0x8050` frame reads as
//!   `NEVER_ENTERED`; a `0x8050` frame has no codec yet (SEAM-19 §3.21), so it is undecodable and latches the handle.
//! - **The matrix.** No `MK` and no floors is a card never activated (only [`JournalFloorStore::create_initial`]
//!   works). An `MK` without floors (the §3.5 step-3 crash window, which recovery resolves, §3.22) and floors without
//!   an `MK` are damage. Damage and rollback latch the handle: every call answers that error, never a fresh or empty
//!   state, so lost or rewritten host state cannot reset the node to unclaimed [ARCH] (ADMIN §1.1 L36).
//! - **Writes.** Each advance is one compare against the fold and one journal batch (one `fdatasync`); the fold moves
//!   only after the batch was acknowledged. A failed write or sync is `OutcomeUnknown` and latches the handle (SEAM-20
//!   INV-ERR-13); a refusal before the write is `Unavailable` and changes nothing.
//!
//! What this does not prove locally (SEAM-13 §3.3): a restore of the whole journal to an older, self-consistent copy
//! under the same `MK`. The verifier and console copies of the floors detect that at the next exchange. Not here yet:
//! the `NodeId` cross-check against `0x8010 NodeIdentityRef` (its own slice), the `0x8020`/`0x8021` floors (CON
//! payloads with no codec yet), the audit record and log line at a latch (the agent has no `tracing` edge yet), and the
//! wiring into the service (S4c).
// The fold reads untrusted on-disk bytes (through the codec): no panic, truncation or overflow (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use std::sync::{Arc, Mutex};

use nv_stx_config::devmode::NEVER_ENTERED;
use nv_stx_identity::floors::{
    self, FloorError, FloorField, FloorStore, IdentityFloors, MAC_KEY_INFO, PAYLOAD_VERSION,
    RECORD_TYPE,
};
use nv_stx_identity::keystore::{KeyStoreError, ServiceKeyStore};
use nv_stx_identity::node::{ActivatedIdentity, MK_KEY_NAME, NodeFingerprint};
use nv_stx_journal::frame::Frame;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::NodeId;

use crate::bootstrap_store::Journal;
use crate::journal::store::PersistError;

/// SEAM-19 host-journal record type `0x8050 DevelopmentModeTransition`.
const DEVELOPMENT_MODE_RECORD: u16 = 0x8050;

/// A key store the agent shares across threads.
pub(crate) type Keys = Arc<dyn ServiceKeyStore + Send + Sync>;

#[derive(Debug, Clone)]
enum State {
    /// No `MK` and no floors.
    NotActivated,
    /// The checked floors.
    Ready(IdentityFloors),
    /// Rollback or damage found at open, or an outcome-unknown write: every call answers this.
    Latched(FloorError),
}

struct Inner {
    journal: Arc<Mutex<dyn Journal>>,
    keys: Keys,
    state: State,
}

/// The agent's [`FloorStore`] over the host journal (module doc). Clones share one state and one journal.
#[derive(Clone)]
pub(crate) struct JournalFloorStore {
    inner: Arc<Mutex<Inner>>,
}

/// The `MK` public key, or `None` when the store has no `MK`.
fn mk_spki(keys: &Keys) -> Result<Option<Vec<u8>>, FloorError> {
    match keys.public_key_spki(MK_KEY_NAME) {
        Ok(spki) => Ok(Some(spki)),
        Err(KeyStoreError::NotFound) => Ok(None),
        Err(_) => Err(FloorError::Damaged("the MK cannot be read")),
    }
}

fn mac_key(keys: &Keys) -> Result<impl std::ops::Deref<Target = [u8; 32]> + use<>, FloorError> {
    // SEAM-13 INV-ID-14: the derived MAC key stays in the key store's zeroizing buffer; it is never logged or returned
    keys.derive_secret(MK_KEY_NAME, MAC_KEY_INFO)
        .map_err(|_| FloorError::Damaged("the floor MAC key cannot be derived"))
}

/// Whether `floors` names the `MK` whose public key is `spki`.
fn names_mk(floors: &IdentityFloors, spki: &[u8]) -> bool {
    NodeFingerprint::compute(floors.node_id.as_bytes(), spki)
        .is_ok_and(|fp| fp == floors.mk_fingerprint)
}

/// The fold of the journal's frames (module doc).
fn fold(frames: &[Frame], read_only: bool, keys: &Keys) -> State {
    match fold_inner(frames, read_only, keys) {
        Ok(state) => state,
        Err(e) => State::Latched(e),
    }
}

fn fold_inner(frames: &[Frame], read_only: bool, keys: &Keys) -> Result<State, FloorError> {
    if read_only {
        return Err(FloorError::Damaged("the host journal is read-only"));
    }
    // Interim rule of SEAM-19 §3.21: no 0x8050 codec exists, so a mode record cannot be read and is never taken as Production
    if frames
        .iter()
        .any(|f| f.record_type == DEVELOPMENT_MODE_RECORD)
    {
        return Err(FloorError::Damaged(
            "a 0x8050 mode record is present and has no codec yet",
        ));
    }
    let records: Vec<&Frame> = frames
        .iter()
        .filter(|f| f.record_type == RECORD_TYPE)
        .collect();
    let spki = match (mk_spki(keys)?, records.is_empty()) {
        (None, true) => return Ok(State::NotActivated),
        // §3.5 item 4 of SEAM-13: a key left without floors is for recovery (§3.22), never a fresh activation
        (Some(_), true) => {
            return Err(FloorError::Damaged("an MK exists without identity floors"));
        }
        (None, false) => return Err(FloorError::Damaged("identity floors exist without an MK")),
        (Some(spki), false) => spki,
    };
    let key = mac_key(keys)?;
    let mut prev: Option<IdentityFloors> = None;
    for f in records {
        // SEAM-13 INV-ID-12: every record is MAC-checked, names the current MK and never decreases a floor
        let rec = IdentityFloors::decode(&f.payload, f.payload_version, &key)?;
        if !names_mk(&rec, &spki) {
            return Err(FloorError::Damaged(
                "a floors record does not name the current MK",
            ));
        }
        if let Some(p) = &prev {
            floors::check_step(p, &rec)?;
        }
        prev = Some(rec);
    }
    let last = prev.ok_or(FloorError::Damaged("no floors record"))?;
    let (mode, epoch) = NEVER_ENTERED;
    let epoch = DevelopmentEpoch::new(epoch).ok_or(FloorError::Damaged("epoch"))?;
    // SEAM-13 INV-ID-12: the floors agree with the mode record (none yet: never entered)
    floors::check_mode(&last, mode, epoch)?;
    Ok(State::Ready(last))
}

/// A journal refusal as this store answers it.
fn persist_error(e: &PersistError) -> FloorError {
    match e {
        // SEAM-20 INV-ERR-13: a failed write or sync may have left the batch durable; the restart refold decides
        PersistError::Io(_) => FloorError::OutcomeUnknown,
        PersistError::ReadOnly
        | PersistError::Budget
        | PersistError::Locked
        | PersistError::Invalid => FloorError::Unavailable,
    }
}

impl JournalFloorStore {
    /// Folds `journal` with the `MK` of `keys` (module doc). A journal whose floors fail any check gives a handle on
    /// which every call answers that error.
    ///
    /// # Errors
    /// [`FloorError::Unavailable`] when the journal's lock is poisoned.
    pub(crate) fn open(journal: Arc<Mutex<dyn Journal>>, keys: Keys) -> Result<Self, FloorError> {
        let state = {
            let j = journal.lock().map_err(|_| FloorError::Unavailable)?;
            fold(j.frames(), j.read_only(), &keys)
        };
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                journal,
                keys,
                state,
            })),
        })
    }

    /// Writes the first floors of a card `node::activate` just activated (SEAM-13 §3.5 step 3): key epoch 1,
    /// `Production` at development epoch 1. Only on a handle that found no `MK` and no floors, and only for the `MK`
    /// now in the key store.
    ///
    /// # Errors
    /// [`FloorError::Immutable`] (`NodeId`) when floors exist; the latched error; [`FloorError::Damaged`] when the
    /// activation is not the key store's `MK`; [`FloorError::Unavailable`] or [`FloorError::OutcomeUnknown`] from the
    /// journal.
    pub(crate) fn create_initial(
        &self,
        activated: &ActivatedIdentity,
    ) -> Result<IdentityFloors, FloorError> {
        let mut inner = self.inner.lock().map_err(|_| FloorError::Unavailable)?;
        match &inner.state {
            State::NotActivated => {}
            // SEAM-13 INV-ID-13: a second activation never writes a second NodeId
            State::Ready(_) => {
                return Err(FloorError::Immutable {
                    field: FloorField::NodeId,
                });
            }
            State::Latched(e) => return Err(e.clone()),
        }
        let spki = mk_spki(&inner.keys)?.ok_or(FloorError::Damaged("no MK in the key store"))?;
        let node = NodeId::from_bytes(activated.node_id)
            .map_err(|_| FloorError::Damaged("the activated NodeId is all-zero"))?;
        let floors = IdentityFloors::initial(node, activated.fingerprint);
        if spki != activated.mk_spki_der || !names_mk(&floors, &spki) {
            return Err(FloorError::Damaged(
                "the activation is not the key store's MK",
            ));
        }
        let key = mac_key(&inner.keys)?;
        let bytes = floors.encode(&key)?;
        let journal = Arc::clone(&inner.journal);
        let mut j = journal.lock().map_err(|_| FloorError::Unavailable)?;
        if j.frames().iter().any(|f| f.record_type == RECORD_TYPE) {
            // floors appeared after open (another handle): never a second first record
            return Err(FloorError::Immutable {
                field: FloorField::NodeId,
            });
        }
        match j.append_batch(&[(RECORD_TYPE, PAYLOAD_VERSION, bytes)]) {
            Ok(_) => {
                inner.state = State::Ready(floors.clone());
                Ok(floors)
            }
            Err(e) => {
                let err = persist_error(&e);
                if err == FloorError::OutcomeUnknown {
                    inner.state = State::Latched(FloorError::OutcomeUnknown);
                }
                Err(err)
            }
        }
    }
}

impl FloorStore for JournalFloorStore {
    fn load(&self) -> Result<IdentityFloors, FloorError> {
        let inner = self.inner.lock().map_err(|_| FloorError::Unavailable)?;
        match &inner.state {
            State::Ready(f) => Ok(f.clone()),
            State::NotActivated => Err(FloorError::NotActivated),
            State::Latched(e) => Err(e.clone()),
        }
    }

    fn advance<F>(&self, f: F) -> Result<IdentityFloors, FloorError>
    where
        F: FnOnce(&mut IdentityFloors) -> Result<(), FloorError>,
    {
        let mut inner = self.inner.lock().map_err(|_| FloorError::Unavailable)?;
        let current = match &inner.state {
            State::Ready(c) => c.clone(),
            State::NotActivated => return Err(FloorError::NotActivated),
            State::Latched(e) => return Err(e.clone()),
        };
        // the MAC key comes from the MK the floors name; a swapped MK latches rather than re-sealing under it
        let spki = mk_spki(&inner.keys)?;
        if !spki.as_deref().is_some_and(|s| names_mk(&current, s)) {
            let e = FloorError::Damaged("the key store's MK is not the one the floors name");
            inner.state = State::Latched(e.clone());
            return Err(e);
        }
        let key = mac_key(&inner.keys)?;
        // SEAM-13 INV-ID-12: the decrease check runs before anything is written
        let (next, bytes) = floors::encode_next(&current, f, &key)?;
        if next.key_epoch != current.key_epoch {
            return Err(FloorError::Unsupported(
                "MK rotation (SEAM-13 §3.5) is not in this slice",
            ));
        }
        // SEAM-13 INV-ID-12: a mode or epoch advance travels in the batch of its 0x8050 record (SEAM-19 §3.21), which
        // has no codec yet; written alone it would fail check_mode at the next open and latch this node itself
        if next.mode != current.mode || next.development_epoch != current.development_epoch {
            return Err(FloorError::Unsupported(
                "a mode or development-epoch advance travels with its 0x8050 record (SEAM-19 §3.21)",
            ));
        }
        let Some(bytes) = bytes else {
            return Ok(next);
        };
        let journal = Arc::clone(&inner.journal);
        let mut j = journal.lock().map_err(|_| FloorError::Unavailable)?;
        match j.append_batch(&[(RECORD_TYPE, PAYLOAD_VERSION, bytes)]) {
            Ok(_) => {
                inner.state = State::Ready(next.clone());
                Ok(next)
            }
            Err(e) => {
                let err = persist_error(&e);
                if err == FloorError::OutcomeUnknown {
                    inner.state = State::Latched(FloorError::OutcomeUnknown);
                }
                Err(err)
            }
        }
    }
}

#[cfg(test)]
mod tests;
