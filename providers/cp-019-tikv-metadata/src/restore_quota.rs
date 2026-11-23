//! S4.18 T4-3e (V7; the SEAM-21 owner nv-stx8's shape and binding conditions): a restore's staging quota reservation,
//! one kind-12 QuotaReservation `0x60` per restore (`RESERVATION_KIND_RESTORE`), namespace scope `0x03` of the restore's
//! own namespace, dimension `0x0004` `logical_total_bytes` only, shard 0, anchored on its `RestoreId`, with no expiry.
//! Every step runs inside the restore's own transaction (SEAM-21 INV-ADM-02: never a transaction of its own), and reads
//! and writes the namespace's grant shard `0x61` (`0x03 ‖ namespace ‖ 0x0004 ‖ 0`, whose `allowance` is the granted
//! `Max`) once per transaction ([`Shard`]: a transaction's reads do not see its own writes):
//!
//! - **Take** ([`on_start`]), once, in the `Validated → Staging` start, before any `0x31` row: the record's estimate
//!   (S4.18 T4-3f: field 31, the verified manifest's `inventory.stored_bytes`) is reserved. No shard means no `Max` grant: nothing is written
//!   (OD-ADM-03 "not counted here"); an estimate of 0 reserves nothing either (OD-ADM-06). Over the allowance is
//!   `ADM_QUOTA_EXCEEDED`, nothing written. The reservation's ID goes to RestoreRecord field 30. A resume
//!   (`Staging(g) → Staging(g + 1)`) and a replayed start take nothing.
//! - **Backstop** ([`on_start`]), in every start, first: a kind-12 reservation of the namespace whose anchor names a
//!   terminal or absent restore is released, at most [`MAX_BACKSTOP`] per start.
//! - **True-up** ([`RestoreTrueUp`], the T4-3b [`VerifyTrueUp`] hook), at `Staged → Verified`: the reservation moves
//!   to Σ `restored_levels.logical_total_bytes` (RestoreRecord field 24, binding condition (a)). An increase is
//!   rechecked against the allowance (`ADM_QUOTA_EXCEEDED`: the verifying transaction rolls back and
//!   [`crate::restore_verify::verify_stage`] fails the restore in a fresh one); a decrease returns the excess; a sum of 0
//!   releases the reservation. With a grant and no reservation (the start reserved nothing: an estimate of 0, or no
//!   grant then) the levels are reserved now, under the hook's fresh ID, with the same recheck. A field 30 naming a
//!   reservation that is gone is `ADM_RESERVATION_FENCED` (a reservation missing where one is required).
//! - **Release** ([`release`]), in the transaction that writes the restore `Failed` or `Aborted`: the reservation's
//!   amount leaves the shard's `reserved` and the record is deleted; field 30 is cleared. No reservation answers
//!   [`Released::Gone`] (idempotent).
//!
//! Field 30 empty on a `Staging`-or-later restore never means "no reservation": [`find`] then looks it up by anchor (the
//! SEAM-21 owner's rule). Promotion's convert is T4-4's (its final transaction, the V7 shape).

use nv_stx_admission::escrow::{self, EscrowRefusal, ShardCounts};
use nv_stx_errors::{NvStxError, adm, md};
use nv_stx_metadata::authority::{
    GuardedTxn, MAX_SCAN_READ, MdError, MetadataScope, QuotaReservationKey, QuotaScope,
    RestoreRecordKey, ScopedRange, UsageCounterShardKey, Versioned,
};
use nv_stx_metadata::records::quota::{
    QuotaReservation, RESERVATION_KIND_RESTORE, RESERVATION_STATE_RESERVED, ReservationEntry,
    SCOPE_KIND_NAMESPACE, UsageCounterShard, sum_shards,
};
use nv_stx_metadata::records::restore::RestoreRecord;
use nv_stx_types::id::{NamespaceId, ReservationId, RestoreId};

use crate::restore::malformed;
use crate::restore_verify::{VerifiedFacts, VerifyTrueUp};

/// SEAM-21 §3.4 `logical_total_bytes`: the one dimension a restore reserves (binding condition (a)).
pub const DIMENSION: u16 = 0x0004;
/// The namespace shard a restore reserves on (`S = 1`, the grant install's shard 0).
pub const SHARD: u16 = 0;
/// The most namespace-scope reservation pages one anchor lookup or backstop reads (each [`MAX_SCAN_READ`] rows); a
/// lookup past it is `MD_BOUND_EXCEEDED`, never a truncated answer.
pub const MAX_LOOKUP_PAGES: u32 = 4;
/// The most leaked reservations one start's backstop releases; the next start releases the rest.
pub const MAX_BACKSTOP: usize = 16;

/// What the caller gives a start to reserve under. The estimate is not the caller's: (S4.18 T4-3f) the start reads the
/// restore record's `reserve_estimate` (field 31, the verified manifest's `inventory.stored_bytes` recorded with the
/// plan).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreReserve {
    /// A fresh `ReservationId` (kernel mint), used only when a reservation is written.
    pub reservation: ReservationId,
    /// (S4.18 T4-3f-2a) A fresh `StagingLeaseId` (kernel mint), recorded as RestoreRecord field 32 `record_lease` by a
    /// start whose record carries none yet; a resume keeps the one recorded.
    pub record_lease: nv_stx_types::id::StagingLeaseId,
}

/// What a [`release`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Released {
    /// The reservation's amount was returned to the shard and its record deleted.
    Released(u64),
    /// No reservation: released earlier, or never taken. Nothing written.
    Gone,
}

fn exceeded() -> MdError {
    NvStxError::builder(adm::ADM_QUOTA_EXCEEDED).build()
}

fn missing() -> MdError {
    NvStxError::builder(adm::ADM_RESERVATION_FENCED).build()
}

fn shard_key(n: NamespaceId) -> UsageCounterShardKey {
    UsageCounterShardKey::namespace(n, DIMENSION, SHARD)
}

/// A fresh kind-12 reservation `id` of `amount` (> 0) anchored on `restore`, inserted (never overwriting).
fn insert_reservation<T: GuardedTxn>(
    txn: &mut T,
    n: NamespaceId,
    restore: RestoreId,
    id: ReservationId,
    amount: u64,
) -> Result<(), MdError> {
    let record = QuotaReservation {
        reservation_id: id.as_bytes().to_vec(),
        kind: RESERVATION_KIND_RESTORE,
        anchor: restore.as_bytes().to_vec(),
        entries: vec![ReservationEntry {
            scope_kind: SCOPE_KIND_NAMESPACE,
            scope_id: n.as_bytes().to_vec(),
            dimension: u32::from(DIMENSION),
            shard: u32::from(SHARD),
            amount,
        }],
        state: RESERVATION_STATE_RESERVED,
        created_tso_ms: txn.start_ts() >> 18,
        // no lease: released by the restore's own terminal transaction or the backstop, never by expiry
        expires_tso_ms: 0,
    };
    // SEAM-21 INV-ADM-09: a restore reservation is never created before its restore record commits (the backstop's
    // "absent = leaked" depends on it)
    txn.put_if_revision(&reservation_key(n, id), &record, None)
}

fn reservation_key(n: NamespaceId, reservation: ReservationId) -> QuotaReservationKey {
    QuotaReservationKey {
        scope: QuotaScope::Namespace(n),
        reservation,
    }
}

fn escrow_error(e: EscrowRefusal) -> MdError {
    match e {
        EscrowRefusal::Exceeded => exceeded(),
        EscrowRefusal::Inconsistent => malformed("a namespace shard is inconsistent"),
    }
}

/// The namespace's grant shard as this transaction read it for update, and the counts it writes back once
/// ([`Self::put`]): a transaction's reads never see its own writes, so every step of one transaction moves these.
pub(crate) struct Shard {
    row: Option<Versioned<UsageCounterShard>>,
    c: ShardCounts,
    moved: bool,
}

impl Shard {
    /// The shard of namespace `n`, read for update (absent: no `Max` grant).
    pub(crate) async fn read<T: GuardedTxn>(txn: &mut T, n: NamespaceId) -> Result<Self, MdError> {
        let row = txn
            .get_for_update::<UsageCounterShard>(&shard_key(n))
            .await?;
        let c = match &row {
            Some(v) => {
                let sum = sum_shards([&v.record]).map_err(MdError::from)?;
                ShardCounts {
                    committed: sum.committed,
                    reserved: sum.reserved,
                }
            }
            None => ShardCounts {
                committed: 0,
                reserved: 0,
            },
        };
        Ok(Self {
            row,
            c,
            moved: false,
        })
    }

    fn allowance(&self) -> Option<u64> {
        self.row.as_ref().map(|v| v.record.allowance)
    }

    /// `amount` leaves `reserved`.
    fn give_back(&mut self, amount: u64) -> Result<(), MdError> {
        if self.row.is_none() {
            return Err(malformed(
                "a restore reservation's namespace shard is absent",
            ));
        }
        if self.c.reserved < amount {
            // refused rather than repaired: the shard holds less than the reservation names
            tracing::error!(
                reserved = self.c.reserved,
                amount,
                "cp-019: a namespace shard holds less reserved than a restore reservation names"
            );
            return Err(malformed(
                "a namespace shard holds less reserved than its restore reservation",
            ));
        }
        self.c = escrow::release(self.c, amount);
        self.moved = true;
        Ok(())
    }

    /// `amount` reserved against the allowance (OD-ADM-06: 0 reserves nothing).
    fn reserve(&mut self, amount: u64) -> Result<u64, MdError> {
        let allowance = self
            .allowance()
            .ok_or_else(|| malformed("a restore reserves on a namespace shard that is absent"))?;
        // SEAM-21 INV-ADM-03: the check and the debit are one step on the counters read for update: committed +
        // reserved <= allowance, `reserved` being every holder's on the shard, never this restore's alone; the caller's
        // transaction writes the shard, the reservation and (at verify) `Verified` together
        let (next, got) =
            escrow::reserve(self.c, 0, i128::from(amount), allowance).map_err(|e| {
                if e == EscrowRefusal::Exceeded {
                    tracing::warn!(
                        amount,
                        allowance,
                        committed = self.c.committed,
                        reserved = self.c.reserved,
                        "cp-019: a restore reservation exceeds the namespace's quota"
                    );
                }
                escrow_error(e)
            })?;
        self.moved |= got > 0;
        self.c = next;
        Ok(got)
    }

    /// The shard written back by compare-and-set at the revision read, when a step moved it.
    pub(crate) fn put<T: GuardedTxn>(self, txn: &mut T, n: NamespaceId) -> Result<(), MdError> {
        let (Some(v), true) = (self.row, self.moved) else {
            return Ok(());
        };
        let mut body = v.record;
        body.reserved = self.c.reserved;
        body.updated_tso_ms = txn.start_ts() >> 18;
        txn.put_if_revision(&shard_key(n), &body, Some(v.revision))
    }
}

/// The amount of `r`, a restore reservation of namespace `n` anchored on `restore`: one entry `{0x03, n, 0x0004, 0}`.
fn amount_of(r: &QuotaReservation, n: NamespaceId, restore: RestoreId) -> Result<u64, MdError> {
    let one = match r.entries.as_slice() {
        [e] => e,
        _ => return Err(malformed("a restore reservation has not one entry")),
    };
    if r.kind != RESERVATION_KIND_RESTORE
        || r.anchor.as_slice() != restore.as_bytes()
        || one.scope_kind != SCOPE_KIND_NAMESPACE
        || one.scope_id.as_slice() != n.as_bytes()
        || one.dimension != u32::from(DIMENSION)
        || one.shard != u32::from(SHARD)
    {
        return Err(malformed(
            "a restore reservation names another restore, scope, dimension or shard",
        ));
    }
    Ok(one.amount)
}

/// The start's quota steps (module docs), inside the start's transaction: the backstop, then (with `take`, the
/// `Validated → Staging` start only) the reservation of `take`'s estimate under its ID. Answers the reservation taken.
///
/// # Errors
/// `ADM_QUOTA_EXCEEDED` when the estimate does not fit beside the shard's committed and reserved usage (the caller
/// writes nothing); `MD_VALUE_MALFORMED` for a corrupt shard or reservation; `MD_BOUND_EXCEEDED`; the store's class.
pub(crate) async fn on_start<T: GuardedTxn>(
    txn: &mut T,
    n: NamespaceId,
    restore: RestoreId,
    take: Option<(u64, ReservationId)>,
) -> Result<Option<ReservationId>, MdError> {
    let mut shard = Shard::read(txn, n).await?;
    backstop(txn, &mut shard, n, restore).await?;
    let mut taken = None;
    if let Some((estimate, id)) = take
        && shard.allowance().is_some()
    {
        // SEAM-21 INV-ADM-01: the restore's stock is reserved before any 0x31 row is staged, in the start's one
        // transaction (a namespace with no Max grant is not counted here, OD-ADM-03: nothing written)
        let amount = shard.reserve(estimate).inspect_err(|e| {
            tracing::warn!(restore = %restore.to_text(), estimate, code = %e.code(), "cp-019: a restore start reserved nothing");
        })?;
        if amount > 0 {
            insert_reservation(txn, n, restore, id, amount)?;
            taken = Some(id);
        }
    }
    shard.put(txn, n)?;
    Ok(taken)
}

/// `restore`'s reservation, read for update: by field 30 of `record` when it names one that exists, else (the SEAM-21
/// owner's rule: an empty field 30 never means none) by its anchor among the namespace's namespace-scope reservations.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a field 30 that is not a `ReservationId`, a reservation of another anchor, scope or shape,
/// or two reservations of one anchor; `MD_BOUND_EXCEEDED` past [`MAX_LOOKUP_PAGES`]; the store's class.
pub(crate) async fn find<T: GuardedTxn>(
    txn: &mut T,
    n: NamespaceId,
    restore: RestoreId,
    record: &RestoreRecord,
) -> Result<Option<(QuotaReservationKey, Versioned<QuotaReservation>, u64)>, MdError> {
    if !record.reservation_id.is_empty() {
        let id = <[u8; 16]>::try_from(record.reservation_id.as_slice())
            .ok()
            .and_then(|b| ReservationId::from_bytes(b).ok())
            .ok_or_else(|| malformed("restore reservation_id is not a ReservationId"))?;
        let key = reservation_key(n, id);
        if let Some(v) = txn.get_for_update::<QuotaReservation>(&key).await? {
            let amount = amount_of(&v.record, n, restore)?;
            return Ok(Some((key, v, amount)));
        }
    }
    let Some(key) = by_anchor(txn, n, restore).await? else {
        return Ok(None);
    };
    let Some(v) = txn.get_for_update::<QuotaReservation>(&key).await? else {
        return Ok(None);
    };
    let amount = amount_of(&v.record, n, restore)?;
    Ok(Some((key, v, amount)))
}

/// The key of the kind-12 reservation anchored on `restore`, by a bounded range read of the namespace's own
/// namespace-scope reservations.
async fn by_anchor<T: GuardedTxn>(
    txn: &mut T,
    n: NamespaceId,
    restore: RestoreId,
) -> Result<Option<QuotaReservationKey>, MdError> {
    let mut found = None;
    let mut after: Option<QuotaReservationKey> = None;
    for _ in 0..MAX_LOOKUP_PAGES {
        let range = ScopedRange::<QuotaReservation>::namespace_reservations(&n);
        let range = match after {
            Some(k) => range.after(k),
            None => range,
        };
        let page = txn.scan(&range, MAX_SCAN_READ).await?;
        for (k, v) in &page {
            if v.record.kind == RESERVATION_KIND_RESTORE
                && v.record.anchor.as_slice() == restore.as_bytes()
            {
                if found.is_some() {
                    return Err(malformed("two reservations anchor one restore"));
                }
                found = Some(*k);
            }
        }
        if u32::try_from(page.len()).is_ok_and(|l| l < MAX_SCAN_READ) {
            return Ok(found);
        }
        after = page.last().map(|(k, _)| *k);
    }
    Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build())
}

/// Release (module docs), inside the transaction that writes `record` (`restore`'s) `Failed` or `Aborted`; field 30 of
/// `record` is cleared.
///
/// # Errors
/// As [`find`]; `MD_VALUE_MALFORMED` for a reservation whose shard is absent or holds less reserved; the store's class.
pub(crate) async fn release<T: GuardedTxn>(
    txn: &mut T,
    n: NamespaceId,
    restore: RestoreId,
    record: &mut RestoreRecord,
) -> Result<Released, MdError> {
    let found = find(txn, n, restore, record).await?;
    record.reservation_id.clear();
    let Some((key, _, amount)) = found else {
        return Ok(Released::Gone);
    };
    let mut shard = Shard::read(txn, n).await?;
    // SEAM-21 INV-ADM-09: the release commits with the restore's terminal state or not at all, and a second one finds
    // nothing and answers Gone (idempotent)
    shard.give_back(amount)?;
    shard.put(txn, n)?;
    txn.delete::<QuotaReservation>(&key)?;
    tracing::info!(restore = %restore.to_text(), amount, "cp-019: a restore's quota reservation is released");
    Ok(Released::Released(amount))
}

/// The backstop (module docs): the namespace's kind-12 reservations whose anchor names a terminal or absent restore
/// other than `restore` are released into `shard`, at most [`MAX_BACKSTOP`]. Answers how many.
///
/// Each release re-reads its restore record for update and its reservation for update at the revision the scan saw,
/// in this (pessimistic) transaction: a restore that is live (or written concurrently) keeps its reservation, and a
/// concurrent write of either row conflicts with this one instead of losing a reservation. `GuardedTxn::delete` has
/// no expected revision, so the conditional delete is that lock plus the revision check.
async fn backstop<T: GuardedTxn>(
    txn: &mut T,
    shard: &mut Shard,
    n: NamespaceId,
    restore: RestoreId,
) -> Result<usize, MdError> {
    let mut leaked: Vec<(QuotaReservationKey, RestoreId, u64)> = Vec::new();
    let mut after: Option<QuotaReservationKey> = None;
    'pages: for _ in 0..MAX_LOOKUP_PAGES {
        let range = ScopedRange::<QuotaReservation>::namespace_reservations(&n);
        let range = match after {
            Some(k) => range.after(k),
            None => range,
        };
        let page = txn.scan(&range, MAX_SCAN_READ).await?;
        for (k, v) in &page {
            if v.record.kind != RESERVATION_KIND_RESTORE {
                continue;
            }
            let anchor = <[u8; 16]>::try_from(v.record.anchor.as_slice())
                .ok()
                .and_then(|b| RestoreId::from_bytes(b).ok())
                .ok_or_else(|| malformed("a restore reservation anchor is not a RestoreId"))?;
            if anchor == restore {
                continue;
            }
            let over = txn
                .get::<RestoreRecord>(&RestoreRecordKey { restore: anchor })
                .await?
                .is_none_or(|r| r.record.state().is_terminal());
            if over {
                if leaked.len() == MAX_BACKSTOP {
                    tracing::warn!(
                        cap = MAX_BACKSTOP,
                        "cp-019: the start backstop hit its cap; the next start releases the rest"
                    );
                    break 'pages;
                }
                leaked.push((*k, anchor, v.revision));
            }
        }
        if u32::try_from(page.len()).is_ok_and(|l| l < MAX_SCAN_READ) {
            break;
        }
        after = page.last().map(|(k, _)| *k);
    }
    let mut released = 0;
    let mut bytes = 0u64;
    for (key, anchor, seen) in leaked {
        // the restore re-read for update: only one still terminal or absent loses its reservation
        let live = txn
            .get_for_update::<RestoreRecord>(&RestoreRecordKey { restore: anchor })
            .await?
            .is_some_and(|r| !r.record.state().is_terminal());
        let Some(v) = txn.get_for_update::<QuotaReservation>(&key).await? else {
            continue;
        };
        if live || v.revision != seen {
            tracing::warn!(
                restore = %anchor.to_text(),
                live,
                "cp-019: the start backstop kept a restore reservation that moved since its scan"
            );
            continue;
        }
        let amount = amount_of(&v.record, n, anchor)?;
        // SEAM-21 INV-ADM-09: a reservation whose restore is over (or gone) is released, never kept counted
        shard.give_back(amount)?;
        txn.delete::<QuotaReservation>(&key)?;
        tracing::warn!(
            restore = %anchor.to_text(),
            amount,
            "cp-019: the start backstop released a leaked restore reservation"
        );
        released += 1;
        bytes = bytes.saturating_add(amount);
    }
    if released > 0 {
        tracing::info!(
            released,
            bytes,
            "cp-019: the start backstop released leaked restore reservations"
        );
    }
    Ok(released)
}

/// The V7 true-up (module docs), the [`VerifyTrueUp`] the verifying transaction runs for a restore of `namespace`.
#[derive(Clone, Copy, Debug)]
pub struct RestoreTrueUp {
    namespace: NamespaceId,
    fresh: ReservationId,
}

impl RestoreTrueUp {
    /// The true-up of `scope`'s restore (its RestoreStage scope's namespace), with `fresh`, a fresh `ReservationId`
    /// (kernel mint) used only when the restore holds no reservation yet.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for a scope with no namespace.
    pub fn new(scope: &MetadataScope, fresh: ReservationId) -> Result<Self, MdError> {
        scope
            .namespace_id()
            .map(|namespace| Self { namespace, fresh })
            .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())
    }
}

impl VerifyTrueUp for RestoreTrueUp {
    async fn true_up<T: GuardedTxn + Send>(
        &self,
        txn: &mut T,
        facts: &VerifiedFacts,
        record: &mut RestoreRecord,
    ) -> Result<(), MdError> {
        let n = self.namespace;
        // binding condition (a): dimension 0x0004 only, from field 24's logical_total_bytes alone
        let target = facts
            .levels
            .iter()
            .try_fold(0u64, |a, l| a.checked_add(l.logical_total_bytes))
            .ok_or_else(|| malformed("restored levels overflow u64"))?;
        let found = find(txn, n, facts.restore, record).await?;
        let mut shard = Shard::read(txn, n).await?;
        let Some((key, held, old)) = found else {
            if !record.reservation_id.is_empty() {
                // the record names a reservation that is gone: never re-reserved silently
                tracing::warn!(
                    restore = %facts.restore.to_text(),
                    "cp-019: a staged restore's reservation is gone"
                );
                return Err(missing());
            }
            if shard.allowance().is_none() || target == 0 {
                // OD-ADM-03 / OD-ADM-06: no Max grant, or nothing restored: nothing is reserved
                return Ok(());
            }
            // SEAM-21 INV-ADM-03: the start reserved nothing (an estimate of 0, or no grant then): the levels are reserved
            // now against the allowance, before Verified
            shard.reserve(target).inspect_err(|e| {
                tracing::warn!(restore = %facts.restore.to_text(), target, code = %e.code(), "cp-019: a restore's true-up was refused");
            })?;
            shard.put(txn, n)?;
            insert_reservation(txn, n, facts.restore, self.fresh, target)?;
            record.reservation_id = self.fresh.as_bytes().to_vec();
            return Ok(());
        };
        if target == old {
            record.reservation_id = key.reservation.as_bytes().to_vec();
            return Ok(());
        }
        // SEAM-21 INV-ADM-03: the reservation moves to the verified levels on the shard read for update: the old amount
        // returns, and the target is reserved again, so an increase is rechecked against the allowance and a decrease
        // returns the excess (OD-ADM-06: a decrease is never refused)
        shard.give_back(old)?;
        if target == 0 {
            shard.put(txn, n)?;
            txn.delete::<QuotaReservation>(&key)?;
            record.reservation_id.clear();
            return Ok(());
        }
        if target > old {
            shard.reserve(target).inspect_err(|e| {
                tracing::warn!(restore = %facts.restore.to_text(), estimate = old, target, code = %e.code(), "cp-019: a restore's true-up was refused");
            })?;
        } else {
            shard.c.reserved = shard.c.reserved.saturating_add(target);
        }
        shard.put(txn, n)?;
        let mut moved = held.record;
        if let Some(e) = moved.entries.first_mut() {
            e.amount = target;
        }
        txn.put_if_revision(&key, &moved, Some(held.revision))?;
        record.reservation_id = key.reservation.as_bytes().to_vec();
        Ok(())
    }
}
