//! SEAM-03 §3.15 (S4.2 task 4 slice 3): the reuse-pin transaction over any [`GuardedTxn`].
//!
//! A writer that reuses a stored record (dedup, metadata-only COPY, a held upload part) pins it conditionally against
//! the record's live generation (MVP §10 L750). [`pin_record`] is that pin: under [`Guard::RecordLive`] it writes the
//! record's RecordDirectory `0x22` entry (`pin_count_hint + 1`) and its RecordPin `0x23` row in the caller's
//! transaction. The retire transaction writes the same entry (`Retiring`, `live_generation + 1`), so of a pin and a
//! retire that overlap exactly one commits; a writer that loses creates a fresh record. `pin_count_hint` is an
//! acceleration only, never proof of reclaimability (SEAM-03 L808): reclamation waits on the RecordPin rows.

use crate::authority::{
    Guard, GuardedTxn, MdError, RecordDirectoryKey, RecordOwnerKey, RecordPinKey, conflict,
};
use crate::records::record_directory::{
    PinKind, ProtectionState, RecordDirectoryEntry, RecordOwner, RecordPin,
};
use nv_stx_errors::{NvStxError, md};
use nv_stx_types::id::{BucketId, RecordId};
use nv_stx_types::name::ObjectKey;

/// The grouped RecordDirectory `0x22` key of `record`, from its RecordOwner `0x2B` intent row (D37 K2). The row was
/// decoded through the §3.5 owner check and R9 (its `record_id` is its key's), so only its object is read here.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a bucket ID or object key the row cannot hold.
pub fn record_entry_key(
    owner: &RecordOwner,
    record: RecordId,
) -> Result<RecordDirectoryKey, MdError> {
    let malformed = || NvStxError::builder(md::MD_VALUE_MALFORMED).build();
    let bucket = <[u8; 16]>::try_from(owner.bucket_id.as_slice())
        .ok()
        .and_then(|b| BucketId::from_bytes(b).ok())
        .ok_or_else(malformed)?;
    let key = ObjectKey::from_wire_bytes(&owner.key).map_err(|_| malformed())?;
    Ok(RecordDirectoryKey {
        bucket,
        key,
        record,
    })
}

/// `Guard::RecordLive` (SEAM-03 §3.15): a reuse pin is admitted only against a record whose RecordDirectory entry is
/// present, at `expected` live generation and `Protected` (SEAM-03 L1734: RecordLive fails for any record that is not
/// `Protected`; XO ruling, 13 November 2026). An absent entry, another generation (the record was retired or flipped
/// since the writer read it), `Staged`, `UnderProtected`, `Retiring` or `Retired` is `MD_CONFLICT`: the writer loses
/// the race and creates a fresh protected record (MVP §10 L750).
///
/// # Errors
/// `MD_CONFLICT` as above; `MD_VALUE_MALFORMED` for a stored state this build does not know (never admitted).
pub fn record_live(entry: Option<&RecordDirectoryEntry>, expected: u64) -> Result<(), MdError> {
    let Some(e) = entry else {
        return Err(conflict());
    };
    let state = e
        .state()
        .map_err(|_| NvStxError::builder(md::MD_VALUE_MALFORMED).build())?;
    match state {
        ProtectionState::Protected if e.live_generation == expected => Ok(()),
        _ => Err(conflict()),
    }
}

/// One reuse pin: who holds `record`, and the live generation the holder read it at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinRequest {
    pub record: RecordId,
    pub kind: PinKind,
    /// The holder's 16-byte ID, of the kind `kind` names (never all zero).
    pub holder: [u8; 16],
    /// The live generation the writer read the entry at; the pin is refused at any other.
    pub live_generation: u64,
    pub created_ns: i64,
    pub expires_ns: Option<i64>,
}

/// Pins `req.record` in `txn` (SEAM-03 §3.15): [`Guard::RecordLive`] at `req.live_generation`, then the entry written
/// with `pin_count_hint + 1` and the RecordPin row. A pin this holder already holds is renewed (its row rewritten) and
/// not counted twice; the entry is written either way, since that write is what orders the pin against a retire. The
/// caller commits `txn`; nothing is durable before that.
///
/// # Errors
/// `MD_CONFLICT` when the record is absent, not `Protected` or at another live generation (the writer creates a fresh
/// record); `MD_VALUE_MALFORMED` for an unknown stored state or an owner row that cannot name the entry; the body
/// checks' errors for a pin with generation 0, a negative `created_ns` or `expires_ns <= created_ns`; and the
/// transaction's own failure class.
pub async fn pin_record<T: GuardedTxn>(txn: &mut T, req: &PinRequest) -> Result<(), MdError> {
    txn.guard(Guard::RecordLive {
        record: req.record,
        live_generation: req.live_generation,
    })
    .await?;
    // SEAM-03 INV-MD-16: the entry is found through the record's RecordOwner 0x2B intent row and read locked, and the
    // guard is re-checked on what was read, so the pin holds against any GuardedTxn (§3.15)
    let Some(owner) = txn
        .get::<RecordOwner>(&RecordOwnerKey { record: req.record })
        .await?
    else {
        return Err(conflict());
    };
    let key = record_entry_key(&owner.record, req.record)?;
    let entry = txn.get_for_update::<RecordDirectoryEntry>(&key).await?;
    record_live(entry.as_ref().map(|e| &e.record), req.live_generation)?;
    let Some(entry) = entry else {
        return Err(conflict());
    };
    let pin_key = RecordPinKey {
        record: req.record,
        kind: req.kind,
        holder: req.holder,
    };
    let held = txn.get_for_update::<RecordPin>(&pin_key).await?;
    let mut e = entry.record;
    if held.is_none() {
        e.pin_count_hint = e.pin_count_hint.saturating_add(1);
    }
    // SEAM-03 INV-MD-43: the pin writes the coordination record the retire writes, so exactly one of them commits
    txn.put(&key, &e)?;
    txn.put(
        &pin_key,
        &RecordPin {
            live_generation_at_pin: req.live_generation,
            created_ns: req.created_ns,
            expires_ns: req.expires_ns,
        },
    )
}

/// (S4.9 slice 1) Moves a reuse from its `staging` pin to the version pin `req` (kind `Version`) in `txn`, the
/// publication transaction: [`Guard::RecordLive`] at `req.live_generation`, the entry read locked and re-checked, the
/// staging row deleted when held, the version row written, and the entry written with `pin_count_hint` counting the
/// version pin once (the staging pin it replaces no longer counts). A staging pin that is gone (never taken, or swept
/// after expiry) is not required: the version pin is then taken as a fresh pin, under the same guard.
///
/// # Errors
/// As [`pin_record`].
pub async fn convert_pin<T: GuardedTxn>(
    txn: &mut T,
    req: &PinRequest,
    staging: &RecordPinKey,
) -> Result<(), MdError> {
    txn.guard(Guard::RecordLive {
        record: req.record,
        live_generation: req.live_generation,
    })
    .await?;
    let Some(owner) = txn
        .get::<RecordOwner>(&RecordOwnerKey { record: req.record })
        .await?
    else {
        return Err(conflict());
    };
    let key = record_entry_key(&owner.record, req.record)?;
    let entry = txn.get_for_update::<RecordDirectoryEntry>(&key).await?;
    record_live(entry.as_ref().map(|e| &e.record), req.live_generation)?;
    let Some(entry) = entry else {
        return Err(conflict());
    };
    let pin_key = RecordPinKey {
        record: req.record,
        kind: req.kind,
        holder: req.holder,
    };
    let mut e = entry.record;
    let staged =
        staging.record == req.record && txn.get_for_update::<RecordPin>(staging).await?.is_some();
    let held = txn.get_for_update::<RecordPin>(&pin_key).await?.is_some();
    if staged {
        txn.delete::<RecordPin>(staging)?;
        if held {
            e.pin_count_hint = e.pin_count_hint.saturating_sub(1);
        }
    } else if !held {
        e.pin_count_hint = e.pin_count_hint.saturating_add(1);
    }
    // SEAM-03 INV-MD-43: the conversion writes the coordination record the retire writes, so exactly one commits
    txn.put(&key, &e)?;
    txn.put(
        &pin_key,
        &RecordPin {
            live_generation_at_pin: req.live_generation,
            created_ns: req.created_ns,
            expires_ns: req.expires_ns,
        },
    )
}

/// What [`unpin_record`] left on the entry it was handed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unpinned {
    /// Whether `pin` was held (its row read locked and now queued for delete).
    pub released: bool,
    /// Whether any OTHER RecordPin `0x23` row of the record remains, from the bounded read at the latest lock
    /// timestamp ([`GuardedTxn::record_pins_locked`]), or the entry's `pin_count_hint` stays above 0 (S4.9 slice 1: the
    /// hint may fast-path "keep", never "retire").
    pub pinned: bool,
}

/// (S4.9 slice 1) Releases `pin` from the record whose RecordDirectory `0x22` entry `entry` the caller has READ
/// LOCKED in `txn` (so the pin read below sees every pin that committed before it), and reports whether the record is
/// still pinned. When `pin` was held its row is deleted and `entry.pin_count_hint` decremented (saturating) in place;
/// the caller then writes `entry` (kept `Protected`, or `Retiring` when nothing is pinned), and that write is what
/// orders this release against a concurrent pin (INV-MD-43). The proof that no pin remains is the bounded RecordPin
/// read of the record's own prefix, never the hint (SEAM-03 L808/L819; nv-stx2's ruling, 22 November 2026): a pin
/// written without its hint update still keeps the record.
///
/// # Errors
/// The transaction's own failure class; `ERR_FEATURE_DISABLED` from an implementor with no pin read (the caller keeps
/// the record).
pub async fn unpin_record<T: GuardedTxn>(
    txn: &mut T,
    entry: &mut RecordDirectoryEntry,
    pin: &RecordPinKey,
) -> Result<Unpinned, MdError> {
    let held = txn.get_for_update::<RecordPin>(pin).await?.is_some();
    if held {
        txn.delete::<RecordPin>(pin)?;
        entry.pin_count_hint = entry.pin_count_hint.saturating_sub(1);
    }
    let pinned = entry.pin_count_hint > 0 || others_pinned(txn, pin.record, &[*pin]).await?;
    Ok(Unpinned {
        released: held,
        pinned,
    })
}

/// (S4.9 slice 1) Whether `record` holds any RecordPin `0x23` row other than those of `mine` (rows this transaction has
/// queued for delete), from one bounded read of the record's own prefix at the latest lock timestamp
/// ([`GuardedTxn::record_pins_locked`]). The caller holds the record's entry lock.
///
/// # Errors
/// As [`GuardedTxn::record_pins_locked`]; `ERR_INTERNAL` for more than 15 rows of `mine`.
pub async fn others_pinned<T: GuardedTxn>(
    txn: &mut T,
    record: RecordId,
    mine: &[RecordPinKey],
) -> Result<bool, MdError> {
    let limit = u32::try_from(mine.len())
        .ok()
        .and_then(|n| n.checked_add(1))
        .filter(|n| *n <= crate::authority::MAX_RECORD_PIN_READ)
        .ok_or_else(|| NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build())?;
    let rows = txn.record_pins_locked(record, limit).await?;
    Ok(rows.iter().any(|(k, _)| !mine.contains(k)))
}
