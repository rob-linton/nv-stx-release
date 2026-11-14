//! The card's identity floors over the host journal (WP-D0-05 slice S1b): the agent's [`JournalFloorStore`], the
//! SEAM-13 §3.3 [`FloorStore`] on record `0x8013 IdentityFloors` (SEAM-19 §3.20; payload and rules
//! [`nv_stx_identity::floors`]).
//!
//! - **One journal, borrowed.** The store is a cloneable handle over the agent's one host journal, shared with the
//!   other record owners (the `bootstrap_store::Journal` trait); it never opens a second `Store`. Lock order is the
//!   handle's state, then the journal; a poisoned lock is `Unavailable`.
//! - **The fold at open.** Every `0x8013` record, in seq order:
//!   - decodes and verifies its `floor_mac` under the key derived from the current `MK` (SEAM-13 §3.5 item 3);
//!   - names the current `MK`: `NodeFingerprint(record.node_id, MK)` equals its `mk_fingerprint`. After an `MK`
//!     recovery rotation (S5.5 slice 2, SEAM-13 §3.5) the fold starts from the latest verified `0x8010` rotation
//!     record's prior floors, authenticated under the new `MK`, and the older records (under the old key) are
//!     skipped (the history fold below);
//!   - passes `check_step` against the record before it, so a replayed or appended older record is a rollback.
//!
//!   The last record must then agree with the mode record (`check_mode`). No `0x8050` frame reads as
//!   `NEVER_ENTERED`; otherwise every `0x8050` frame decodes through `nv_stx_config::devmode_record` (v1), each epoch
//!   rises above the one before it (except `Disabling → ProductionIneligible`, which keeps its epoch: [`follows`]),
//!   and the last record is the mode (SEAM-19 §3.21, the floor reading of `0x8050`). A
//!   frame of an unknown `payload_version`, or one the codec refuses, is undecodable and latches the handle damaged
//!   (never `Production`); a `0x8050` frame on a card with no floors is damage too.
//! - **Mode transitions** ([`JournalFloorStore::advance_mode`]): the `0x8013` advance of `mode` and
//!   `development_epoch`, the `0x8050` record and its audit record travel in one `LocalOnly` batch (SEAM-19 §3.21:
//!   "every `0x8050` batch carries the `0x8013` floor advance in the same batch").
//! - **The matrix.** No `MK` and no floors is a card never activated (only [`JournalFloorStore::create_initial`]
//!   works). An `MK` without floors (the §3.5 step-3 crash window, which recovery resolves, §3.22) and floors without
//!   an `MK` are damage. Damage and rollback latch the handle: every call answers that error, never a fresh or empty
//!   state, so lost or rewritten host state cannot reset the node to unclaimed [ARCH] (ADMIN §1.1 L36).
//! - **Writes.** Each advance is one compare against the fold and one journal batch (one `fdatasync`); the fold moves
//!   only after the batch was acknowledged. A failed write or sync is `OutcomeUnknown` and latches the handle (SEAM-20
//!   INV-ERR-13); a refusal before the write is `Unavailable` and changes nothing. `advance`'s closure runs with the
//!   host journal locked, so it must not call back into this store or touch any other journal owner.
//! - **Several handles.** Clones share one state; two `open`s over the one journal are independent handles. Every
//!   call first compares the seq of the journal's last `0x8013`/`0x8050` frame with the one the handle last folded or
//!   wrote, under the journal lock, and on a difference refolds with the open-time checks. So floors another handle
//!   wrote are served (and refused or latched exactly as at open), a handle never reports "not activated" over them,
//!   and an advance never writes from a stale view, which would drop the other handle's role and latch the node as a
//!   rollback at the next open. A latch stays: only a restart refolds a latched handle. A journal that moved but is
//!   read-only (an I/O error of another owner) answers `Unavailable` and keeps the state.
//!
//! What this does not prove locally (SEAM-13 §3.3): a restore of the whole journal to an older, self-consistent copy
//! under the same `MK`. The verifier and console copies of the floors detect that at the next exchange. Not here yet:
//! the `NodeId` cross-check against the `0x8010` activation record, the `0x8020`/`0x8021` floors (CON
//! payloads with no codec yet), the audit record and log line at a latch (the agent has no `tracing` edge yet), and the
//! wiring into the service (S4c).
// The fold reads untrusted on-disk bytes (through the codec): no panic, truncation or overflow (SEAM-01 §3.11).
#![deny(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use nv_stx_config::devmode::{NEVER_ENTERED, NodeMode};
use nv_stx_config::devmode_record::{self as mode_rec, DevelopmentModeRecord, RecordError};
use nv_stx_errors::ErrorCode;
use nv_stx_identity::floors::{
    self, FloorError, FloorField, FloorStore, IdentityFloors, MAC_KEY_INFO, PAYLOAD_VERSION,
    RECORD_TYPE,
};
use nv_stx_identity::keystore::{KeyStoreError, ServiceKeyStore};
use nv_stx_identity::node::{ActivatedIdentity, MK_KEY_NAME, NodeFingerprint};
use nv_stx_identity::node_ref::{
    self, NodeIdentityRef, PriorIdentity, RotationReason, SignedNodeIdentityRef,
    VerifiedNodeIdentityRef,
};
use nv_stx_journal::frame::{FLAG_BATCH_END, FLAG_SNAPSHOT, FLAG_TOMBSTONE, Frame};
use nv_stx_journal::tombstone;
use nv_stx_types::generation::{DevelopmentEpoch, KeyEpoch};
use nv_stx_types::id::NodeId;

use crate::bootstrap_store::Journal;
use crate::journal::fold::{FoldError, FoldKey, FoldOwner};
use crate::journal::store::{PersistError, PersistPhase};

/// SEAM-19 host-journal record type `0x8050 DevelopmentModeTransition`.
const DEVELOPMENT_MODE_RECORD: u16 = mode_rec::RECORD_TYPE;

/// Whether a `0x8050` record at `next` may follow one at `prev` (S1.8 task 7, ruling R1; nv-stx3's v2 ruling of
/// 15 November 2026). A requalification (`requalify`: a v2 record, key 5) is exactly the step `ProductionIneligible →
/// Production` at the same epoch (SEAM-19 §3.21: the epoch moves at enable and disable only). Any other record: its
/// epoch rises, or it is the one step `Disabling → ProductionIneligible` at the same epoch (epoch + 1 at every enable
/// and every disable, not per step, so the disable's last step keeps the `Disabling` record's epoch); and it never
/// reaches `Production`, which only a requalification leads back to (CT-DEP-18: no flag-only exit). Every other step
/// is a rollback.
pub(crate) fn follows(
    prev: (NodeMode, DevelopmentEpoch),
    next: (NodeMode, DevelopmentEpoch),
    requalify: bool,
) -> bool {
    if requalify {
        return next.1 == prev.1
            && prev.0 == NodeMode::ProductionIneligible
            && next.0 == NodeMode::Production;
    }
    next.0 != NodeMode::Production
        && (next.1 > prev.1
            || (next.1 == prev.1
                && prev.0 == NodeMode::Disabling
                && next.0 == NodeMode::ProductionIneligible))
}

/// The journal's `0x8050` records in seq order, each with its frame's seq (SEAM-19 §3.21, the floor reading of
/// `0x8050`): every frame decodes through the codec at its `payload_version`, and each record [`follows`] the one
/// before it, starting from `NEVER_ENTERED` (every enable and every disable takes epoch + 1; `ProductionIneligible`
/// keeps its `Disabling`'s; a requalification keeps its `ProductionIneligible`'s).
///
/// # Errors
/// [`FloorError::Damaged`]: a frame of an unknown `payload_version`, one the codec refuses (undecodable, so
/// management-only, never `Production`), or a requalification on any step but `ProductionIneligible → Production`;
/// [`FloorError::Rollback`] (`DevelopmentEpoch`): any other record that does not follow.
pub(crate) fn mode_records(
    frames: &[Frame],
) -> Result<Vec<(u64, DevelopmentModeRecord)>, FloorError> {
    let mut out = Vec::new();
    let mut last = NEVER_ENTERED;
    for f in frames
        .iter()
        .filter(|f| f.record_type == DEVELOPMENT_MODE_RECORD)
    {
        // per SEAM-19 §3.21, an unreadable mode record is never read as Production; the handle latches damaged
        let rec = mode_rec::decode(&f.payload, f.payload_version).map_err(|e| match e {
            RecordError::UnknownPayloadVersion(_) => {
                FloorError::Damaged("a 0x8050 mode record has an unknown payload_version")
            }
            _ => FloorError::Damaged("a 0x8050 mode record does not decode"),
        })?;
        // SEAM-13 INV-ID-12: a replayed or reordered transition never lowers the epoch; an equal one only completes a
        // disable or requalifies (follows); per nv-stx3's v2 ruling a v2 record off its one step is damage
        let next = (rec.mode, rec.development_epoch);
        let requalify = rec.requalification.is_some();
        if !follows(last, next, requalify) {
            return Err(if requalify {
                FloorError::Damaged(
                    "a 0x8050 requalification is not on the step ProductionIneligible -> Production",
                )
            } else {
                FloorError::Rollback {
                    field: FloorField::DevelopmentEpoch,
                }
            });
        }
        last = next;
        out.push((f.seq, rec));
    }
    Ok(out)
}

/// The persisted `(mode, epoch)`: `NEVER_ENTERED` when the journal holds no `0x8050` frame, else the last record's.
///
/// # Errors
/// As [`mode_records`].
pub(crate) fn persisted_mode(frames: &[Frame]) -> Result<(NodeMode, DevelopmentEpoch), FloorError> {
    Ok(mode_records(frames)?
        .last()
        .map_or(NEVER_ENTERED, |(_, r)| (r.mode, r.development_epoch)))
}

/// Why [`JournalFloorStore::advance_mode`] wrote nothing, or may have written its batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ModeWriteError {
    /// The floors refused before any write: the latched error, not activated, a swapped `MK`, an epoch that does not
    /// rise, or a refused step.
    Floors(FloorError),
    /// The `0x8050` record breaks its codec's rules: nothing was written.
    Record,
    /// A requalification breaks a batch rule the writer checks (nv-stx3's v2 ruling): nothing was written.
    Requalification(&'static str),
    /// An `MK` recovery rotation was refused before any write (not `ProductionIneligible`, no staged key).
    Rotation(&'static str),
    /// The journal refused (nothing written) or failed (outcome unknown; the handle latched) the batch: the code a
    /// management caller renders ([`PersistError::code`] at append).
    Journal(ErrorCode),
}

/// A key store the agent shares across threads.
pub(crate) type Keys = Arc<dyn ServiceKeyStore + Send + Sync>;

#[derive(Debug, Clone)]
enum State {
    /// No `MK` and no floors.
    NotActivated,
    /// The checked floors.
    Ready(IdentityFloors),
    /// Rollback or damage found at open or by a refold (module doc, "Several handles"), an `MK` swapped under the
    /// handle, or an outcome-unknown write: every call answers this until a restart refolds.
    Latched(FloorError),
}

struct Inner {
    journal: Arc<Mutex<dyn Journal>>,
    keys: Keys,
    state: State,
    /// The seq of the last `0x8013` or `0x8050` frame this handle folded or wrote (`None`: no such frame).
    seen: Option<u64>,
}

/// The seq of the journal's last `0x8013` or `0x8050` frame: the frames the fold reads.
fn last_folded_seq(frames: &[Frame]) -> Option<u64> {
    frames
        .iter()
        .rev()
        .find(|f| f.record_type == RECORD_TYPE || f.record_type == DEVELOPMENT_MODE_RECORD)
        .map(|f| f.seq)
}

/// The journal's frames as a fold reads them: the kept frames, then the newest snapshot's tombstone runs as frames
/// (flags `snapshot | tombstone`, at their run's last seq), which `Journal::frames` does not return. A missing frame
/// is compacted only when one of these covers it.
fn fold_frames(j: &dyn Journal) -> Cow<'_, [Frame]> {
    let runs = j.tombstones();
    if runs.is_empty() {
        return Cow::Borrowed(j.frames());
    }
    let mut v = j.frames().to_vec();
    v.extend(runs.iter().map(|t| Frame {
        flags: FLAG_SNAPSHOT | FLAG_TOMBSTONE,
        seq: t.last_seq,
        record_type: tombstone::RECORD_TYPE,
        payload_version: tombstone::PAYLOAD_VERSION,
        payload: tombstone::encode(t),
    }));
    Cow::Owned(v)
}

/// Brings the handle's state up to the journal it holds locked (module doc, "Several handles").
///
/// # Errors
/// [`FloorError::Unavailable`] when the journal moved but is read-only: the state is kept, never latched.
fn sync(inner: &mut Inner, j: &dyn Journal) -> Result<(), FloorError> {
    // SEAM-13 INV-ID-12: a latch is sticky; only a restart refolds a latched handle
    if matches!(inner.state, State::Latched(_)) {
        return Ok(());
    }
    // SEAM-13 INV-ID-12: the key survives compaction (SEAM-19 0.44): the fold keeps the max-seq 0x8013 frame and never
    // drops a 0x8050, so the last folded seq is unchanged; a frame another handle appended still moves it
    let last = last_folded_seq(j.frames());
    if last == inner.seen {
        return Ok(());
    }
    if j.read_only() {
        // a transient I/O error of another record owner is never sticky floor damage; a restart decides
        return Err(FloorError::Unavailable);
    }
    // SEAM-13 INV-ID-12: another handle's records are taken only after the checks a restart applies (fold)
    inner.state = fold(&fold_frames(j), false, &inner.keys);
    inner.seen = last;
    Ok(())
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
    // per SEAM-19 §3.21, the floor reading of 0x8050: every v1 record decodes and drives the mode floor; an unknown
    // payload_version or a refused record latches damaged, never Production
    let (mode, epoch) = persisted_mode(frames)?;
    let entered = frames
        .iter()
        .any(|f| f.record_type == DEVELOPMENT_MODE_RECORD);
    match fold_floors_epochs(frames, keys)? {
        // per SEAM-19 §3.21, every 0x8050 batch carries its 0x8013 advance, so a mode record without floors is damage
        None if entered => Err(FloorError::Damaged(
            "a 0x8050 mode record exists without identity floors",
        )),
        None => Ok(State::NotActivated),
        Some((last, epochs)) => {
            // SEAM-13 INV-ID-12: the floors agree with the mode record (NEVER_ENTERED when there is none)
            floors::check_mode(&last, mode, epoch)?;
            check_requalifications(frames, &mode_records(frames)?, &epochs, last.key_epoch)?;
            Ok(State::Ready(last))
        }
    }
}

/// Whether frame `f` is a `0x8013` floors record still inside its batch (no `batch_end` flag): the floors of the
/// `0x8050` record that follows it at the next seq (`advance_mode`'s order: floors, mode record, audit).
fn opens_mode_batch(f: &Frame) -> bool {
    f.record_type == RECORD_TYPE && f.flags & FLAG_BATCH_END == 0
}

/// Whether a compaction tombstone of the floors family covers `seq`: a `0x8002` run `{family 0x8013, first..=last}` in
/// the snapshot the journal opened from (`nv_stx_journal::tombstone`). A missing frame with no such run is lost, not
/// compacted.
fn compacted_floors(frames: &[Frame], seq: u64) -> bool {
    frames.iter().any(|f| {
        f.record_type == tombstone::RECORD_TYPE
            && tombstone::decode(&f.payload)
                .is_ok_and(|t| t.family == RECORD_TYPE && (t.first_seq..=t.last_seq).contains(&seq))
    })
}

/// The `key_epoch` of the floors in the batch of the `0x8050` record at `seq` (the `0x8013` at `seq − 1`): `Ok(None)`
/// when compaction dropped it (a tombstone covers it).
///
/// # Errors
/// [`FloorError::Damaged`]: a frame of another type, or a `0x8013` that ends its own batch, at `seq − 1`, or no frame
/// there and no tombstone covering it.
fn batch_key_epoch(
    frames: &[Frame],
    epochs: &[(u64, KeyEpoch)],
    seq: u64,
) -> Result<Option<KeyEpoch>, FloorError> {
    let damaged = FloorError::Damaged("a 0x8050 record is not in the batch of its 0x8013 floors");
    let prev = seq.checked_sub(1).ok_or(damaged.clone())?;
    match frames.iter().find(|f| f.seq == prev) {
        Some(f) if opens_mode_batch(f) => epochs
            .iter()
            .find(|(s, _)| *s == prev)
            .map(|(_, e)| Some(*e))
            .ok_or(damaged),
        // a snapshot's tombstone frame sits at its run's last (dropped) seq, so it may stand at seq − 1
        Some(f) if f.record_type != tombstone::RECORD_TYPE => Err(damaged),
        _ if compacted_floors(frames, prev) => Ok(None),
        _ => Err(damaged),
    }
}

/// The prior key epoch of the latest recovery rotation written after the `0x8050` record at `seq` (the 1a+1b review's
/// M1): a recovery rotation runs only on a `ProductionIneligible` node, so after the disable at `seq` its prior key epoch
/// is the key epoch held at the disable. `None` when there is none. The latest `0x8010` was verified by the fold.
fn rotation_prior_after(frames: &[Frame], seq: u64) -> Option<KeyEpoch> {
    frames
        .iter()
        .rev()
        .filter(|f| f.record_type == node_ref::RECORD_TYPE && f.seq > seq)
        .find_map(|f| {
            let s = NodeIdentityRef::decode(&f.payload, f.payload_version).ok()?;
            let r = s.unverified();
            (r.reason == RotationReason::Recovery)
                .then_some(r.prior.as_ref().map(|p| p.key_epoch))
                .flatten()
        })
}

/// The batch rules of every requalification record (nv-stx3's v2 ruling of 15 November 2026, compaction-safe form):
/// `rotated_key_epoch` is the `key_epoch` of the `0x8013` in its batch, and above the one in the batch of the
/// `ProductionIneligible` record before it, so the credentials were rotated since the disable. Where compaction dropped
/// either floors frame (a tombstone covers it), only what survives is checked: `rotated_key_epoch` is at most the last
/// floors' `key_epoch` (floors never decrease); the writer ([`JournalFloorStore::advance_mode`]) checked the rest.
///
/// # Errors
/// [`FloorError::Damaged`] for any rule broken.
fn check_requalifications(
    frames: &[Frame],
    records: &[(u64, DevelopmentModeRecord)],
    epochs: &[(u64, KeyEpoch)],
    last_key_epoch: KeyEpoch,
) -> Result<(), FloorError> {
    let mut before: Option<u64> = None;
    for (seq, rec) in records {
        if let Some(q) = &rec.requalification {
            let rotated = q.rotated_key_epoch;
            if rotated > last_key_epoch {
                return Err(FloorError::Damaged(
                    "a requalification's rotated_key_epoch is above the identity floors",
                ));
            }
            if batch_key_epoch(frames, epochs, *seq)?.is_some_and(|e| e != rotated) {
                return Err(FloorError::Damaged(
                    "a requalification's rotated_key_epoch is not its batch's key_epoch",
                ));
            }
            // mode_records proved the record before it is the ProductionIneligible one
            let at_disable = match before {
                Some(p) => batch_key_epoch(frames, epochs, p)?,
                None => None,
            };
            if at_disable.is_some_and(|e| rotated <= e) {
                return Err(FloorError::Damaged(
                    "a requalification's credentials were not rotated since the disable",
                ));
            }
        }
        before = Some(*seq);
    }
    Ok(())
}

/// The last floors and each `0x8013` record's `(seq, key_epoch)`, in seq order.
type FloorsWithEpochs = (IdentityFloors, Vec<(u64, KeyEpoch)>);

/// How a fold treats floors frames it cannot see.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum View {
    /// The journal as opened: a frame missing before or at a rotation must be covered by a floors tombstone.
    Journal,
    /// A compaction owner's view ([`IdentityFloorsFold::check`]): only `0x8013` and `0x8010` frames, never the
    /// tombstones of earlier compactions, so a missing pre-rotation frame is taken as compacted. The open fold is the
    /// strict one; this view only compares the history's floors with the folded floors.
    Compaction,
}

/// Whether an earlier compaction's floors tombstone covers any seq below `seq`.
fn compacted_before(frames: &[Frame], seq: u64) -> bool {
    frames.iter().any(|f| {
        f.record_type == tombstone::RECORD_TYPE
            && tombstone::decode(&f.payload)
                .is_ok_and(|t| t.family == RECORD_TYPE && t.first_seq < seq)
    })
}

/// The journal's latest `0x8010` rotation record, verified under the current `MK` (`spki`), with its seq. Every
/// `0x8010` frame decodes strictly, names one `NodeId` and has a key epoch above the one before it; only the latest is
/// verified (the earlier ones' keys are destroyed and their carried floors superseded).
///
/// # Errors
/// [`FloorError::Damaged`] for any rule broken, including a latest record that does not verify under the current `MK`.
fn latest_rotation(
    frames: &[Frame],
    spki: &[u8],
) -> Result<Option<(u64, VerifiedNodeIdentityRef)>, FloorError> {
    let mut last: Option<(u64, SignedNodeIdentityRef)> = None;
    for f in frames
        .iter()
        .filter(|f| f.record_type == node_ref::RECORD_TYPE)
    {
        let s = NodeIdentityRef::decode(&f.payload, f.payload_version)?;
        if let Some((_, p)) = &last {
            // SEAM-13 INV-ID-12: key epochs only rise, and the NodeId never changes (INV-ID-13)
            if s.unverified().key_epoch <= p.unverified().key_epoch
                || s.unverified().node_id != p.unverified().node_id
            {
                return Err(FloorError::Damaged(
                    "the 0x8010 rotation records do not rise under one NodeId",
                ));
            }
        }
        last = Some((f.seq, s));
    }
    last.map(|(seq, s)| s.verify(spki).map(|v| (seq, v)))
        .transpose()
}

/// The `0x8013` records (with the `0x8010` rotations, [`fold_floors_view`]): the last floors and each record's seq and
/// `key_epoch`; `None` for a card never activated. The mode check is the caller's.
fn fold_floors_epochs(
    frames: &[Frame],
    keys: &Keys,
) -> Result<Option<FloorsWithEpochs>, FloorError> {
    fold_floors_view(frames, keys, View::Journal)
}

/// The floors fold over a history that may span `MK` recovery rotations (SEAM-13 §3.5; the SEAM-17/-19 co-owner's
/// ruling of 15 November 2026, and nv-stx's must-have 1):
/// - no rotation record (or only an activation record): every `0x8013` is MAC-checked under the current `MK`, names it,
///   and passes `check_step` against the one before it;
/// - otherwise the fold starts from the latest rotation's carried prior floors (authenticated by the new `MK`'s
///   signature). The `0x8013` records before it are the history it signed (digest and last record), unless a floors
///   tombstone covers a pre-rotation seq. Its batch's `0x8013` is at its seq + 1 with its key epoch (or compacted away),
///   and every later record is MAC-checked under the current `MK`, names it and passes `check_step` from the carried
///   floors. A rotation with no floors under the new key is damage.
fn fold_floors_view(
    frames: &[Frame],
    keys: &Keys,
    view: View,
) -> Result<Option<FloorsWithEpochs>, FloorError> {
    let records: Vec<&Frame> = frames
        .iter()
        .filter(|f| f.record_type == RECORD_TYPE)
        .collect();
    let spki = match (mk_spki(keys)?, records.is_empty()) {
        (None, true) => return Ok(None),
        // §3.5 item 4 of SEAM-13: a key left without floors is for recovery (§3.22), never a fresh activation
        (Some(_), true) => {
            return Err(FloorError::Damaged("an MK exists without identity floors"));
        }
        (None, false) => return Err(FloorError::Damaged("identity floors exist without an MK")),
        (Some(spki), false) => spki,
    };
    let key = mac_key(keys)?;
    let rotation = latest_rotation(frames, &spki)?
        .filter(|(_, v)| v.record.reason != RotationReason::Activation);
    let mut epochs = Vec::with_capacity(records.len());
    let mut prev: Option<IdentityFloors> = None;
    let mut after = None;
    if let Some((rseq, v)) = &rotation {
        let carried = v
            .carried
            .clone()
            .ok_or(FloorError::Damaged("a rotation record carries no floors"))?;
        let pre: Vec<(u64, u16, &[u8])> = records
            .iter()
            .filter(|f| f.seq < *rseq)
            .map(|f| (f.seq, f.payload_version, f.payload.as_slice()))
            .collect();
        let compacted = view == View::Compaction || compacted_before(frames, *rseq);
        // SEAM-13 INV-ID-12: the old history is the one the rotation signed; only a compaction may have shortened it
        match v.attested_history(&pre) {
            Ok(hist) => epochs.extend(pre.iter().zip(hist).map(|((s, _, _), h)| (*s, h.key_epoch))),
            Err(_) if compacted => {}
            Err(e) => return Err(e),
        }
        let next = rseq
            .checked_add(1)
            .ok_or(FloorError::Damaged("a rotation record at the last seq"))?;
        match frames.iter().find(|f| f.seq == next) {
            Some(f) if f.record_type == RECORD_TYPE => {}
            // a snapshot's tombstone frame sits at its run's last (dropped) seq
            Some(f) if f.record_type != tombstone::RECORD_TYPE => {
                return Err(FloorError::Damaged(
                    "a rotation record is not followed by its floors",
                ));
            }
            _ if view == View::Compaction || compacted_floors(frames, next) => {}
            _ => {
                return Err(FloorError::Damaged(
                    "a rotation record is not followed by its floors",
                ));
            }
        }
        prev = Some(carried);
        after = Some((*rseq, next, v.record.key_epoch));
    }
    let mut post = 0usize;
    for f in records
        .iter()
        .filter(|f| after.is_none_or(|(rseq, _, _)| f.seq > rseq))
    {
        // SEAM-13 INV-ID-12: every record is MAC-checked, names the current MK and never decreases a floor
        let rec = IdentityFloors::decode(&f.payload, f.payload_version, &key)?;
        if !names_mk(&rec, &spki) {
            return Err(FloorError::Damaged(
                "a floors record does not name the current MK",
            ));
        }
        if after.is_some_and(|(_, next, e)| f.seq == next && rec.key_epoch != e) {
            return Err(FloorError::Damaged(
                "a rotation's floors are not at its key epoch",
            ));
        }
        if let Some(p) = &prev {
            floors::check_step(p, &rec)?;
        }
        epochs.push((f.seq, rec.key_epoch));
        prev = Some(rec);
        post = post.saturating_add(1);
    }
    if post == 0 {
        return Err(FloorError::Damaged("no floors record under the current MK"));
    }
    prev.ok_or(FloorError::Damaged("no floors record"))
        .map(|last| Some((last, epochs)))
}

/// The key-store name of a new `MK` between its generation and the rotation batch (SEAM-13 §3.5 recovery rotation):
/// it becomes [`MK_KEY_NAME`] only after the batch is durable ([`ServiceKeyStore::replace`]); one left at start is
/// settled by [`settle_staged_mk`].
pub(crate) const MK_STAGING_KEY_NAME: &str = "mk-next";

/// What [`rotation_batch`] builds an `MK` recovery rotation from.
pub(crate) struct RotationInput<'a> {
    /// The floors the open-time fold of the whole journal reached (every record MAC-checked under the old `MK`).
    pub(crate) current: &'a IdentityFloors,
    /// The last `0x8013` payload in the journal, carried verbatim.
    pub(crate) prior_bytes: &'a [u8],
    /// The old `MK`'s floor MAC key.
    pub(crate) old_key: &'a [u8; 32],
    /// [`node_ref::history_digest`] over every `0x8013` frame in the journal.
    pub(crate) history: [u8; 32],
    /// The new `MK`'s SubjectPublicKeyInfo.
    pub(crate) new_spki: &'a [u8],
    /// The new `MK`'s floor MAC key.
    pub(crate) new_key: &'a [u8; 32],
    /// Informational (key 7).
    pub(crate) issued_at_ms: u64,
}

/// The rotation batch's new floors (their payload, MAC'd under the new `MK`) and its unsigned `0x8010` record. nv-stx's
/// must-have 2 (15 November 2026): the carried prior floors are the fold of the whole old history, so `prior_bytes`
/// must decode under the old `MK` to exactly `current`; and `check_step(current, next)` must pass, so a rotation never
/// lowers a floor. `adjust` runs on the next floors after the rotation fields (the product passes a no-op; a test
/// passes a lowering).
///
/// # Errors
/// [`FloorError::Damaged`] when the carried floors are not `current`, [`check_step`](floors::check_step)'s refusals,
/// and the codecs' refusals.
pub(crate) fn rotation_batch<F>(
    input: &RotationInput<'_>,
    adjust: F,
) -> Result<(IdentityFloors, Vec<u8>, NodeIdentityRef), FloorError>
where
    F: FnOnce(&mut IdentityFloors) -> Result<(), FloorError>,
{
    let cur = input.current;
    // SEAM-13 INV-ID-12: the prior floors a rotation carries are the fold of the whole old history, MAC-checked under
    // the old MK, never an older record that also verifies
    let carried = IdentityFloors::decode(input.prior_bytes, PAYLOAD_VERSION, input.old_key)?;
    if &carried != cur {
        return Err(FloorError::Damaged(
            "the carried floors are not the fold of the whole history",
        ));
    }
    let new_fp = NodeFingerprint::compute(cur.node_id.as_bytes(), input.new_spki)
        .map_err(|_| FloorError::Damaged("the new MK has no fingerprint"))?;
    let key_epoch = cur
        .key_epoch
        .get()
        .checked_add(1)
        .and_then(KeyEpoch::new)
        .ok_or(FloorError::Damaged("the key epoch is exhausted"))?;
    // SEAM-13 INV-ID-12: check_step(current, next) runs inside encode_next before anything is written
    let (next, bytes) = floors::encode_next(
        cur,
        |f| {
            f.key_epoch = key_epoch;
            f.mk_fingerprint = new_fp;
            adjust(f)
        },
        input.new_key,
    )?;
    let bytes = bytes.ok_or(FloorError::Damaged("a rotation left the floors unchanged"))?;
    let record = NodeIdentityRef {
        node_id: cur.node_id,
        key_epoch,
        mk_fingerprint: new_fp,
        reason: RotationReason::Recovery,
        prior: Some(PriorIdentity {
            key_epoch: cur.key_epoch,
            mk_fingerprint: cur.mk_fingerprint,
            prior_floors: input.prior_bytes.to_vec(),
            prior_history_sha256: input.history,
        }),
        issued_at_ms: input.issued_at_ms,
    };
    Ok((next, bytes, record))
}

/// What [`settle_staged_mk`] did with a staged `MK` it found at start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Settled {
    /// No staged key: nothing to do.
    Nothing,
    /// The rotation batch was durable before the crash: the staged key replaced the old `MK`, which is destroyed.
    Promoted,
    /// The batch was not durable: the orphan staged key was destroyed; the old `MK` and floors stand.
    Discarded,
}

/// Settles an `MK` recovery rotation that a crash interrupted between its key steps (the SEAM-17/-19 co-owner's Q3
/// ruling, 15 November 2026), before the floors are opened. A staged key the journal's latest `0x8010` names and that
/// record verifies under, means the batch was durable: the staged key replaces the old `MK`, destroying it
/// (idempotently: a crash in this step leaves one key or the other). Any other staged key is an orphan of a batch that
/// never became durable, and is destroyed.
///
/// # Errors
/// [`FloorError::Damaged`] when a `0x8010` does not decode, [`FloorError::Unavailable`] when the key store fails.
pub(crate) fn settle_staged_mk(frames: &[Frame], keys: &Keys) -> Result<Settled, FloorError> {
    let staged = match keys.public_key_spki(MK_STAGING_KEY_NAME) {
        Ok(spki) => spki,
        Err(KeyStoreError::NotFound) => return Ok(Settled::Nothing),
        Err(_) => return Err(FloorError::Unavailable),
    };
    let latest = frames
        .iter()
        .rev()
        .find(|f| f.record_type == node_ref::RECORD_TYPE)
        .map(|f| NodeIdentityRef::decode(&f.payload, f.payload_version))
        .transpose()?;
    // SEAM-13 INV-ID-14: the staged key becomes the MK only when the durable rotation record names it and verifies
    let durable = latest.is_some_and(|s| s.verify(&staged).is_ok());
    if durable {
        keys.replace(MK_STAGING_KEY_NAME, MK_KEY_NAME)
            .map_err(|_| FloorError::Unavailable)?;
        Ok(Settled::Promoted)
    } else {
        keys.destroy(MK_STAGING_KEY_NAME)
            .map_err(|_| FloorError::Unavailable)?;
        Ok(Settled::Discarded)
    }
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
        // a full audit share (SEAM-18 §3.9 floors) is refused before any write too: nothing happened
        PersistError::AuditReserveFull => FloorError::Unavailable,
    }
}

impl JournalFloorStore {
    /// Folds `journal` with the `MK` of `keys` (module doc). A journal whose floors fail any check gives a handle on
    /// which every call answers that error.
    ///
    /// # Errors
    /// [`FloorError::Unavailable`] when the journal's lock is poisoned.
    pub(crate) fn open(journal: Arc<Mutex<dyn Journal>>, keys: Keys) -> Result<Self, FloorError> {
        let (state, seen) = {
            let j = journal.lock().map_err(|_| FloorError::Unavailable)?;
            (
                fold(&fold_frames(&*j), j.read_only(), &keys),
                last_folded_seq(j.frames()),
            )
        };
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                journal,
                keys,
                state,
                seen,
            })),
        })
    }

    /// Refolds the handle from the journal as [`Self::open`] does, after an in-place rebuild of the journal (SEAM-17
    /// §3.19 Journal rebuild row): the rebuild proved the floors' frames byte-identical and every frame on disk one that
    /// was acknowledged, so an outcome-unknown latch has no batch left to miss. The state is the open's on the same
    /// frames, exactly what a restart refolds; a rollback or damage latches again.
    ///
    /// # Errors
    /// [`FloorError::Unavailable`] when a lock is poisoned.
    pub(crate) fn refold_after_rebuild(&self) -> Result<(), FloorError> {
        let mut inner = self.inner.lock().map_err(|_| FloorError::Unavailable)?;
        let journal = Arc::clone(&inner.journal);
        let j = journal.lock().map_err(|_| FloorError::Unavailable)?;
        // SEAM-13 INV-ID-12: the open's checks, never "latest wins"
        inner.state = fold(&fold_frames(&*j), j.read_only(), &inner.keys);
        inner.seen = last_folded_seq(j.frames());
        Ok(())
    }

    /// Writes the first floors of a card `node::activate` just activated (SEAM-13 §3.5 step 3): key epoch 1,
    /// `Production` at development epoch 1. Only on a handle whose journal holds no floors record, and only for the
    /// `MK` now in the key store. Floors another handle wrote since open are folded first (module doc).
    ///
    /// # Errors
    /// [`FloorError::Immutable`] (`NodeId`) when floors exist, including floors another handle wrote since open that
    /// pass the open-time checks; the latched error, including the check that floors written since open fail;
    /// [`FloorError::Damaged`] when the activation is not the key store's `MK`; [`FloorError::Unavailable`] or
    /// [`FloorError::OutcomeUnknown`] from the journal.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "the service's first enable writes its audit record in this batch (create_initial_with)"
        )
    )]
    pub(crate) fn create_initial(
        &self,
        activated: &ActivatedIdentity,
    ) -> Result<IdentityFloors, FloorError> {
        self.create_initial_with(activated, &[])
    }

    /// [`Self::create_initial`], with `also` (the first enable's audit record, WP-D0-11 (d)) in the floors' batch:
    /// both are committed by one `fdatasync`, or neither is.
    ///
    /// # Errors
    /// As [`Self::create_initial`].
    pub(crate) fn create_initial_with(
        &self,
        activated: &ActivatedIdentity,
        also: &[(u16, u16, Vec<u8>)],
    ) -> Result<IdentityFloors, FloorError> {
        let mut inner = self.inner.lock().map_err(|_| FloorError::Unavailable)?;
        let journal = Arc::clone(&inner.journal);
        let mut j = journal.lock().map_err(|_| FloorError::Unavailable)?;
        sync(&mut inner, &*j)?;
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
        if j.frames().iter().any(|f| f.record_type == RECORD_TYPE) {
            // SEAM-13 INV-ID-13: never a second first record (unreachable after sync, kept as the write's own guard)
            return Err(FloorError::Immutable {
                field: FloorField::NodeId,
            });
        }
        let mut batch = Vec::with_capacity(also.len().saturating_add(1));
        batch.push((RECORD_TYPE, PAYLOAD_VERSION, bytes));
        batch.extend_from_slice(also);
        match j.append_batch(&batch) {
            Ok(_) => {
                inner.state = State::Ready(floors.clone());
                inner.seen = last_folded_seq(j.frames());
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

    /// The `key_epoch` of the floors written in the batch of the last `0x8050` record (the disable's
    /// `ProductionIneligible` record, for a node awaiting requalification): `Ok(None)` when there is no mode record or
    /// compaction dropped those floors.
    ///
    /// # Errors
    /// The handle's latched error, or the batch rules' damage (as the fold).
    pub(crate) fn last_mode_batch_key_epoch(&self) -> Result<Option<KeyEpoch>, FloorError> {
        let mut inner = self.inner.lock().map_err(|_| FloorError::Unavailable)?;
        let journal = Arc::clone(&inner.journal);
        let j = journal.lock().map_err(|_| FloorError::Unavailable)?;
        sync(&mut inner, &*j)?;
        if let State::Latched(e) = &inner.state {
            return Err(e.clone());
        }
        let Some((seq, _)) = mode_records(&fold_frames(&*j))?.pop() else {
            return Ok(None);
        };
        let epochs = fold_floors_epochs(&fold_frames(&*j), &inner.keys)?
            .map(|(_, e)| e)
            .unwrap_or_default();
        // M1: a compacted disable batch falls back to the recovery rotation's prior key epoch
        Ok(batch_key_epoch(&fold_frames(&*j), &epochs, seq)?
            .or(rotation_prior_after(&fold_frames(&*j), seq)))
    }

    /// Writes one development-mode transition (SEAM-19 §3.21): the floors advanced to `rec`'s `mode` and
    /// `development_epoch` (`0x8013`), the `0x8050` record and `also` (its audit record), as one `LocalOnly` batch
    /// committed by one `fdatasync`, or not at all. `rec` must [`follow`](follows) the persisted record. The journal stays
    /// locked from the sync through the append (module doc, "Several handles").
    ///
    /// # Errors
    /// [`ModeWriteError::Floors`] before any write (the latched error, `NotActivated`, a swapped `MK`, which latches,
    /// an epoch that does not rise, a refused step); [`ModeWriteError::Record`] when the record breaks its codec's
    /// rules; [`ModeWriteError::Journal`] with the journal's code: a refusal wrote nothing, an I/O failure is
    /// `ERR_OUTCOME_UNKNOWN` and latches the handle (the restart refold decides).
    pub(crate) fn advance_mode(
        &self,
        rec: &DevelopmentModeRecord,
        also: &[(u16, u16, Vec<u8>)],
    ) -> Result<IdentityFloors, ModeWriteError> {
        let floors_err = ModeWriteError::Floors;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| floors_err(FloorError::Unavailable))?;
        let journal = Arc::clone(&inner.journal);
        let mut j = journal
            .lock()
            .map_err(|_| floors_err(FloorError::Unavailable))?;
        sync(&mut inner, &*j).map_err(floors_err)?;
        let current = match &inner.state {
            State::Ready(c) => c.clone(),
            State::NotActivated => return Err(floors_err(FloorError::NotActivated)),
            State::Latched(e) => return Err(floors_err(e.clone())),
        };
        let spki = mk_spki(&inner.keys).map_err(floors_err)?;
        if !spki.as_deref().is_some_and(|s| names_mk(&current, s)) {
            let e = FloorError::Damaged("the key store's MK is not the one the floors name");
            inner.state = State::Latched(e.clone());
            return Err(floors_err(e));
        }
        // SEAM-13 INV-ID-12: the transition follows the persisted mode record: its epoch rises, it completes a disable
        // at the same epoch, or it requalifies (the fold checked the history at sync, so this re-read cannot fail on a
        // Ready handle)
        let records = mode_records(&fold_frames(&*j)).map_err(floors_err)?;
        let persisted = records
            .last()
            .map_or(NEVER_ENTERED, |(_, r)| (r.mode, r.development_epoch));
        if !follows(
            persisted,
            (rec.mode, rec.development_epoch),
            rec.requalification.is_some(),
        ) {
            return Err(floors_err(FloorError::Rollback {
                field: FloorField::DevelopmentEpoch,
            }));
        }
        if let Some(q) = &rec.requalification {
            // per nv-stx3's v2 ruling, the writer checks the batch rules exactly: this batch's 0x8013 keeps the
            // floors' key_epoch, which must be the rotated one and above the one in the disable's batch
            if q.rotated_key_epoch != current.key_epoch {
                return Err(ModeWriteError::Requalification(
                    "rotated_key_epoch is not the identity floors' key_epoch",
                ));
            }
            let epochs = fold_floors_epochs(&fold_frames(&*j), &inner.keys)
                .map_err(floors_err)?
                .map(|(_, e)| e)
                .unwrap_or_default();
            // M1 of the 1a+1b review: where compaction dropped the disable batch's floors, the recovery rotation
            // written since carries the key epoch held at the disable
            let at_disable = match records.last() {
                Some((seq, _)) => batch_key_epoch(&fold_frames(&*j), &epochs, *seq)
                    .map_err(floors_err)?
                    .or(rotation_prior_after(&fold_frames(&*j), *seq)),
                None => None,
            };
            match at_disable {
                None => {
                    return Err(ModeWriteError::Requalification(
                        "the floors of the disable's batch were compacted: the key epoch at the disable is unknown",
                    ));
                }
                Some(e) if q.rotated_key_epoch <= e => {
                    return Err(ModeWriteError::Requalification(
                        "the credentials were not rotated since the disable",
                    ));
                }
                Some(_) => {}
            }
        }
        let record = mode_rec::encode(rec).map_err(|_| ModeWriteError::Record)?;
        let key = mac_key(&inner.keys).map_err(floors_err)?;
        let (mode, epoch) = (rec.mode, rec.development_epoch);
        let (next, bytes) = floors::encode_next(
            &current,
            |f| {
                f.mode = mode;
                f.development_epoch = epoch;
                Ok(())
            },
            &key,
        )
        .map_err(floors_err)?;
        let bytes = bytes.ok_or(floors_err(FloorError::Damaged(
            "a mode transition left the floors unchanged",
        )))?;
        let mut batch = Vec::with_capacity(also.len().saturating_add(2));
        batch.push((RECORD_TYPE, PAYLOAD_VERSION, bytes));
        batch.push((DEVELOPMENT_MODE_RECORD, rec.payload_version(), record));
        batch.extend_from_slice(also);
        // per SEAM-19 §3.21, the floor advance, the mode record and its audit record are one batch, one fdatasync
        match j.append_local_only(&batch) {
            Ok(_) => {
                inner.state = State::Ready(next.clone());
                inner.seen = last_folded_seq(j.frames());
                Ok(next)
            }
            Err(e) => {
                if matches!(e, PersistError::Io(_)) {
                    // SEAM-20 INV-ERR-13: the batch may be durable; only a restart refold decides
                    inner.state = State::Latched(FloorError::OutcomeUnknown);
                }
                Err(ModeWriteError::Journal(e.code(PersistPhase::Append)))
            }
        }
    }

    /// Performs an `MK` recovery rotation (SEAM-13 §3.5, §3.3 item 8) on a node whose persisted mode is
    /// `ProductionIneligible`: generates the new `MK` under [`MK_STAGING_KEY_NAME`], writes the `0x8010` rotation record
    /// it signs, the `0x8013` floors at key epoch + 1 under its fingerprint (MAC'd under it) and `also` (the audit
    /// record) as one `Recovery`-class batch committed by one `fdatasync`, then replaces the old `MK` with it. The
    /// journal stays locked throughout. A crash between the batch and the replace, or before the batch, is settled at
    /// the next start ([`settle_staged_mk`]). The agent's TLS identities, attester and relay still hold the old `MK`
    /// certificate: the caller asks for a restart.
    ///
    /// # Errors
    /// [`ModeWriteError::Floors`] before any write (the latched error, `NotActivated`, a swapped `MK`, which latches,
    /// [`rotation_batch`]'s refusals, a key store that cannot generate; a durable batch whose new key could not replace
    /// the old one, which latches until the restart settles it); [`ModeWriteError::Rotation`] for a node not
    /// `ProductionIneligible`; [`ModeWriteError::Journal`] as [`Self::advance_mode`].
    pub(crate) fn rotate_mk_recovery(
        &self,
        issued_at_ms: u64,
        also: &[(u16, u16, Vec<u8>)],
    ) -> Result<IdentityFloors, ModeWriteError> {
        let floors_err = ModeWriteError::Floors;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| floors_err(FloorError::Unavailable))?;
        let journal = Arc::clone(&inner.journal);
        let mut j = journal
            .lock()
            .map_err(|_| floors_err(FloorError::Unavailable))?;
        sync(&mut inner, &*j).map_err(floors_err)?;
        let current = match &inner.state {
            State::Ready(c) => c.clone(),
            State::NotActivated => return Err(floors_err(FloorError::NotActivated)),
            State::Latched(e) => return Err(floors_err(e.clone())),
        };
        let spki = mk_spki(&inner.keys).map_err(floors_err)?;
        if !spki.as_deref().is_some_and(|s| names_mk(&current, s)) {
            let e = FloorError::Damaged("the key store's MK is not the one the floors name");
            inner.state = State::Latched(e.clone());
            return Err(floors_err(e));
        }
        // SEAM-13 INV-ID-19: the recovery rotation is the development exit's, on a ProductionIneligible node only
        if persisted_mode(&fold_frames(&*j)).map_err(floors_err)?.0
            != NodeMode::ProductionIneligible
        {
            return Err(ModeWriteError::Rotation(
                "an MK recovery rotation needs a ProductionIneligible node",
            ));
        }
        let history: Vec<&Frame> = j
            .frames()
            .iter()
            .filter(|f| f.record_type == RECORD_TYPE)
            .collect();
        let prior_bytes = history
            .last()
            .map(|f| f.payload.clone())
            .ok_or(floors_err(FloorError::Damaged("no floors record")))?;
        let digest =
            node_ref::history_digest(history.iter().map(|f| (f.seq, f.payload.as_slice())))
                .map_err(floors_err)?;
        // SEAM-13 INV-ID-14: a fresh new MK under the staging name (an orphan of an earlier failed attempt is destroyed
        // first; it never became durable, or the start would have promoted it)
        match inner.keys.destroy(MK_STAGING_KEY_NAME) {
            Ok(()) | Err(KeyStoreError::NotFound) => {}
            Err(_) => return Err(floors_err(FloorError::Unavailable)),
        }
        let new_spki = inner
            .keys
            .generate(MK_STAGING_KEY_NAME)
            .map_err(|_| floors_err(FloorError::Unavailable))?;
        let old_key = mac_key(&inner.keys).map_err(floors_err)?;
        let new_key = inner
            .keys
            .derive_secret(MK_STAGING_KEY_NAME, MAC_KEY_INFO)
            .map_err(|_| floors_err(FloorError::Unavailable))?;
        let input = RotationInput {
            current: &current,
            prior_bytes: &prior_bytes,
            old_key: &old_key,
            history: digest,
            new_spki: &new_spki,
            new_key: &new_key,
            issued_at_ms,
        };
        let (next, floors_bytes, record) =
            rotation_batch(&input, |_| Ok(())).map_err(floors_err)?;
        let record_bytes = record
            .sign(&*inner.keys, MK_STAGING_KEY_NAME)
            .map_err(floors_err)?;
        let mut batch = Vec::with_capacity(also.len().saturating_add(2));
        batch.push((
            node_ref::RECORD_TYPE,
            node_ref::PAYLOAD_VERSION,
            record_bytes,
        ));
        batch.push((RECORD_TYPE, PAYLOAD_VERSION, floors_bytes));
        batch.extend_from_slice(also);
        // (SEAM-13 §3.3 item 8) A recovery MK rotation is a Recovery-class batch, its 0x8010 beside its 0x8013
        match j.append_recovery_action(&batch) {
            Ok(_) => {
                inner.seen = last_folded_seq(j.frames());
                // (SEAM-13 §3.5) The old MK is destroyed only after the batch is durable (replace is one rename)
                if inner
                    .keys
                    .replace(MK_STAGING_KEY_NAME, MK_KEY_NAME)
                    .is_err()
                {
                    let e = FloorError::Damaged(
                        "the MK rotation is durable but the new MK is not in place: restart the agent",
                    );
                    inner.state = State::Latched(e.clone());
                    return Err(floors_err(e));
                }
                inner.state = State::Ready(next.clone());
                Ok(next)
            }
            Err(e) => {
                if matches!(e, PersistError::Io(_)) {
                    // SEAM-20 INV-ERR-13: the batch may be durable; the restart's settle and refold decide
                    inner.state = State::Latched(FloorError::OutcomeUnknown);
                } else {
                    // refused before any write: the staged key is an orphan
                    let _ = inner.keys.destroy(MK_STAGING_KEY_NAME);
                }
                Err(ModeWriteError::Journal(e.code(PersistPhase::Append)))
            }
        }
    }
}

impl FloorStore for JournalFloorStore {
    fn load(&self) -> Result<IdentityFloors, FloorError> {
        let mut inner = self.inner.lock().map_err(|_| FloorError::Unavailable)?;
        let journal = Arc::clone(&inner.journal);
        let j = journal.lock().map_err(|_| FloorError::Unavailable)?;
        sync(&mut inner, &*j)?;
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
        // the journal stays locked from the sync through the append: no other handle writes in between, so `f` runs
        // on what the journal holds, never on a stale view (module doc, "Several handles")
        let journal = Arc::clone(&inner.journal);
        let mut j = journal.lock().map_err(|_| FloorError::Unavailable)?;
        sync(&mut inner, &*j)?;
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
        // SEAM-13 INV-ID-12: a mode or epoch advance travels in the batch of its 0x8050 record (SEAM-19 §3.21), through
        // advance_mode; written alone it would fail check_mode at the next open and latch this node itself
        if next.mode != current.mode || next.development_epoch != current.development_epoch {
            return Err(FloorError::Unsupported(
                "a mode or development-epoch advance travels with its 0x8050 record (SEAM-19 §3.21)",
            ));
        }
        let Some(bytes) = bytes else {
            return Ok(next);
        };
        match j.append_batch(&[(RECORD_TYPE, PAYLOAD_VERSION, bytes)]) {
            Ok(_) => {
                inner.state = State::Ready(next.clone());
                inner.seen = last_folded_seq(j.frames());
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

/// The `0x8013 IdentityFloors` fold owner (SEAM-19 0.44 compaction folding; SEAM-13 §3.3; plan §8.10.2): a pure value
/// holding the key store only (MED-2: never a lock or a journal handle; L2: the MAC key is derived inside `check`,
/// never held across calls).
pub(crate) struct IdentityFloorsFold {
    keys: Keys,
}

impl IdentityFloorsFold {
    /// The owner over the card's key store.
    pub(crate) fn new(keys: Keys) -> Self {
        IdentityFloorsFold { keys }
    }
}

impl FoldOwner for IdentityFloorsFold {
    /// `0x8013` and, per nv-stx's must-have 1 (15 November 2026), the `0x8010` rotation records the floors fold starts
    /// from after an `MK` recovery rotation.
    fn record_types(&self) -> &'static [u16] {
        &[RECORD_TYPE, node_ref::RECORD_TYPE]
    }

    /// One key for every floors record: the card has one floors value, and the last record is the whole of it. A
    /// rotation record's key is its `NodeId` (the latest rotation is the whole of the card's `MK` identity).
    fn key(&self, f: &Frame) -> Result<Option<FoldKey>, FoldError> {
        match f.record_type {
            RECORD_TYPE => Ok(Some(FoldKey(Vec::new()))),
            node_ref::RECORD_TYPE => NodeIdentityRef::decode(&f.payload, f.payload_version)
                .map(|s| Some(FoldKey(s.unverified().node_id.as_bytes().to_vec())))
                .map_err(|_| FoldError::Undecodable("a 0x8010 rotation record does not decode")),
            _ => Err(FoldError::Undecodable("not an IdentityFloors frame")),
        }
    }

    /// Every earlier record may go beside the last: `check` proves the last is the fold of them all (for `0x8010`,
    /// the latest rotation's carried floors stand for every earlier one).
    fn may_drop(&self, _superseded: &Frame, _kept: &Frame) -> Result<bool, FoldError> {
        Ok(true)
    }

    /// The open-time floors fold (MAC, MK and `check_step` over every record) over `full` must reach the same floors
    /// as over `folded`: a history whose last record lowers a floor or replays an older one fails the first fold, so
    /// it is never compacted into a clean-looking single record. The `check_mode` half is not repeated here: the
    /// owner sees only `0x8013` frames, compaction never drops a `0x8050` and keeps the last floors record, so the
    /// mode cross-check is the same before and after the fold.
    fn check(&self, full: &[&Frame], folded: &[&Frame]) -> Result<(), FoldError> {
        if full.is_empty() {
            return Ok(());
        }
        let own = |v: &[&Frame]| v.iter().map(|f| (*f).clone()).collect::<Vec<Frame>>();
        // SEAM-13 INV-ID-12: a fold that would hide a lowered or replayed floor is refused, never written
        let whole = fold_floors_view(&own(full), &self.keys, View::Compaction)
            .map_err(|_| FoldError::Refused("the floors history does not fold"))?;
        let kept = fold_floors_view(&own(folded), &self.keys, View::Compaction)
            .map_err(|_| FoldError::Refused("the folded floors do not fold"))?;
        match (whole, kept) {
            (Some((a, _)), Some((b, _))) if a == b => Ok(()),
            _ => Err(FoldError::Refused(
                "the folded floors differ from the history's",
            )),
        }
    }
}

// crate-visible for the console renew's real-floors test (its `ineligible` helper)
#[cfg(test)]
pub(crate) mod tests;
