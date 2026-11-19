//! Ledger integration (SEAM-25 §3.7, §3.11, §3.12): the attribution principal, the pure counter-checkpoint position
//! classifier, the pure intake planner of the §3.11 intake loop, and the pure closure rules of §3.12.2
//! ([`close_decision`]) with the exact level integral ([`integrate`]).
//!
//! [`checkpoint_position`] is the dedup and gap oracle for one producer's checkpoints in one namespace: given the
//! producer's cursor (`IntakeCursor` kind 2, §3.24) and a checkpoint's position, it says whether intake applies it,
//! skips it as a duplicate, holds it for its predecessor, opens a new epoch (with or without a `producer-restart` gap)
//! or records a `reset_seen` restart. It is pure: no clock, no I/O, no state. The producer tests use it as their
//! independent oracle, and [`plan_batch`] reuses it.
//!
//! [`plan_batch`] turns one class-filtered `read_outbox` batch of a namespace and that namespace's intake cursors into
//! a [`Plan`]: the new cursors, one `UsageBatch` per cursor that applied evidence, the `IntervalUsage` deltas per
//! (interval, meter, attribution) and the `GapRecord`s. CP-023 writes all of it in ONE admin transaction, then acks
//! the outbox to the new partition cursors (§3.10-§3.11). It is pure: no clock, no I/O, no float.
//!
//! - Lifecycle, transfer, boundary and reconcile events are deduplicated by `(partition, commit_order)` against the
//!   partition cursor; checkpoints by `(producer, boot_epoch, seq)` against the producer-epoch cursor, and a seq is
//!   applied only with all its parts.
//! - A checkpoint held for its predecessor is not persisted: partition 0's cursor stops before it, so the next read
//!   returns it again, and the events of partition 0 at or past it wait with it (checkpoints past it are applied and
//!   come back as duplicates). A held seq is released when its predecessor arrives, or when a later epoch of the same
//!   producer shows its epoch has ended; the missing seqs then become a `producer-restart` gap. The caller passes every
//!   stored epoch cursor of each producer in the batch (one prefix scan per producer), so a re-read checkpoint of an
//!   older epoch is recognised as a duplicate.
//! - A frontier below the cursor, an event above the frontier or two events at one commit order stop that partition
//!   (`BIL_EVIDENCE_SEQUENCE`); evidence that fails [`evidence::decode`] stops it at that event (never skipped, §5).
//!
//! Built elsewhere, each with the owner of its state: the `cumulative-mismatch` cross-check needs the per-series
//! `cumulative[]` of the producer cursor, which `IntakeCursor` v1 does not carry yet; `producer-silent` gaps and
//! `UsageCorrection` rows for closed intervals are the closer's (no interval closes before it exists, so every row
//! here is an open interval's); a `feed-reset` gap is recorded by the intake worker on `MD_FEED_GAP`, before any
//! batch; the `metering-disabled` range is recorded by the enable step's §3.13 baseline, because disabling
//! deregisters the consumer; the `AttributionBoundary` row and the `storage.versions` move of a transfer are the
//! closer's (§3.21); a reconcile body is returned in [`Plan::reconciliations`] for the `Reconciliation` document.

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_types::id::{BucketId, NamespaceId, PrincipalId, ProducerId};

use crate::evidence::{
    self, Body, CounterCheckpoint, EvidenceError, MeteringEvidence, ReconcileDelta, boundary_kind,
};
use crate::family::LEDGER_INTERVAL_MS;
use crate::meter::MeterOrdinal;
use crate::money::BilError;
use crate::quantity::Quantity;
use crate::records::{CURSOR_KIND_PRODUCER, CursorKey, GapRecord, IntakeCursor, RecordError};
use crate::records::{IntervalStatus, close_reason, interval_state};
use crate::records::{UsageBatch, UsageKey, UsageRow, gap_reason};

/// Who a row is attributed to (§3.7). Producers write `Principal` or `Anonymous`; `Deleted` is the ledger's view of a
/// principal deleted after it was charged (INV-BIL-28).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum PrincipalRef {
    /// An authenticated principal.
    Principal(PrincipalId),
    /// An anonymous request.
    Anonymous,
    /// A principal deleted after it was charged; its rows stay.
    Deleted(PrincipalId),
}

/// `SeriesDelta.principal_kind` of a principal.
pub const PRINCIPAL_KIND_PRINCIPAL: u32 = 1;
/// `SeriesDelta.principal_kind` of an anonymous request.
pub const PRINCIPAL_KIND_ANONYMOUS: u32 = 2;

/// The SEAM-18 `ProducerEpoch` fields of a packed `boot_epoch` (`(boot_seq << 32) | boot_nonce`, §3.9).
#[must_use]
pub fn unpack_epoch(boot_epoch: u64) -> (u32, u32) {
    // SEAM-25 INV-BIL-03: the high half is boot_seq, the low half boot_nonce, so epochs order by boot_seq; each half
    // is 32 bits after the shift or mask, so neither conversion can fail
    let boot_seq = u32::try_from(boot_epoch >> 32).unwrap_or(u32::MAX);
    let boot_nonce = u32::try_from(boot_epoch & 0xFFFF_FFFF).unwrap_or(u32::MAX);
    (boot_seq, boot_nonce)
}

/// A producer's intake cursor in one namespace (`IntakeCursor` kind 2, §3.11/§3.24): its latest epoch and what was
/// applied in it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CheckpointCursor {
    /// The producer.
    pub producer: ProducerId,
    /// The latest epoch seen, packed.
    pub boot_epoch: u64,
    /// The last applied seq in that epoch.
    pub last_applied_seq: u64,
    /// `interval_end_ms` of the last applied checkpoint.
    pub last_interval_end_ms: i64,
    /// The last applied checkpoint carried `final`.
    pub final_seen: bool,
}

/// The position fields of one checkpoint.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CheckpointPosition {
    /// The producer.
    pub producer: ProducerId,
    /// Its packed epoch.
    pub boot_epoch: u64,
    /// Its seq.
    pub seq: u64,
    /// Its `interval_start_ms`.
    pub interval_start_ms: i64,
}

/// A `producer-restart` gap's span (§3.11).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GapSpan {
    /// The previous epoch's `last_interval_end_ms`.
    pub from_ms: i64,
    /// The new epoch's first `interval_start_ms`.
    pub to_ms: i64,
}

/// What intake does with a checkpoint (§3.11).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Position {
    /// `seq == last_applied_seq + 1` in the cursor's epoch (or seq 1 of a producer's first epoch): apply it.
    Apply,
    /// `seq ≤ last_applied_seq` in the cursor's epoch: already applied, skip it.
    Duplicate,
    /// A seq past the next one (or a new epoch not starting at 1): hold it until its predecessor or the epoch's end.
    Hold,
    /// seq 1 of a higher `boot_seq`: a new epoch. `gap` is the `producer-restart` gap when the previous epoch ended
    /// without `final`; `None` after a `final`.
    NewEpoch {
        /// The gap to record, if any.
        gap: Option<GapSpan>,
    },
    /// An equal or lower `boot_seq` with another nonce (lost producer state, SEAM-18 OD-TEL-11): a `producer-restart`
    /// gap with `reset_seen`.
    ResetSeen,
    /// The cursor belongs to another producer: the caller passed the wrong cursor.
    ForeignProducer,
}

/// The §3.11 classification of `ckpt` against the producer's cursor (`None`: the producer's first checkpoint in this
/// namespace).
#[must_use]
pub fn checkpoint_position(
    cursor: Option<&CheckpointCursor>,
    ckpt: &CheckpointPosition,
) -> Position {
    let Some(c) = cursor else {
        // the first epoch intake sees starts at seq 1; anything later waits for its predecessor
        return if ckpt.seq == 1 {
            Position::Apply
        } else {
            Position::Hold
        };
    };
    if c.producer != ckpt.producer {
        return Position::ForeignProducer;
    }
    if ckpt.boot_epoch == c.boot_epoch {
        // SEAM-25 INV-BIL-03: a checkpoint is applied once, by its durable position (producer, epoch, seq)
        return if ckpt.seq <= c.last_applied_seq {
            Position::Duplicate
        } else if c.last_applied_seq.checked_add(1) == Some(ckpt.seq) {
            Position::Apply
        } else {
            Position::Hold
        };
    }
    let (seq_now, _) = unpack_epoch(c.boot_epoch);
    let (seq_new, _) = unpack_epoch(ckpt.boot_epoch);
    if seq_new <= seq_now {
        // SEAM-25 INV-BIL-04: lost producer state is a recorded gap with reset_seen, never a merge into the old epoch
        return Position::ResetSeen;
    }
    if ckpt.seq != 1 {
        return Position::Hold;
    }
    // SEAM-25 INV-BIL-04: an epoch that ended without `final` leaves a visible producer-restart gap
    Position::NewEpoch {
        gap: (!c.final_seen).then_some(GapSpan {
            from_ms: c.last_interval_end_ms,
            to_ms: ckpt.interval_start_ms,
        }),
    }
}

impl CheckpointCursor {
    /// The cursor stored under `IntakeCursor` key `(cursor_kind 2, producer ‖ boot_epoch)`.
    ///
    /// # Errors
    /// [`RecordError`] when `body` is not a producer cursor.
    pub fn from_record(
        producer: ProducerId,
        boot_epoch: u64,
        body: &IntakeCursor,
    ) -> Result<CheckpointCursor, RecordError> {
        crate::records::check_intake_cursor(body)?;
        if body.cursor_kind != CURSOR_KIND_PRODUCER {
            return Err(RecordError("not a producer cursor"));
        }
        Ok(CheckpointCursor {
            producer,
            boot_epoch,
            last_applied_seq: body.last_applied_seq,
            last_interval_end_ms: body.last_interval_end_ms,
            final_seen: body.r#final,
        })
    }

    /// Its `IntakeCursor` key and body.
    #[must_use]
    pub fn to_record(&self) -> (CursorKey, IntakeCursor) {
        (
            CursorKey::Producer {
                producer: self.producer,
                boot_epoch: self.boot_epoch,
            },
            IntakeCursor {
                cursor_kind: CURSOR_KIND_PRODUCER,
                last_applied_order: 0,
                last_applied_seq: self.last_applied_seq,
                last_interval_end_ms: self.last_interval_end_ms,
                r#final: self.final_seen,
            },
        )
    }
}

/// The ledger interval length intake assigns quantities by (§3.12.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LedgerInterval(i64);

impl LedgerInterval {
    // SEAM-25 OD-BIL-03: one hour, UTC aligned, fixed per release
    /// The release interval, [`LEDGER_INTERVAL_MS`].
    pub const RELEASE: LedgerInterval = LedgerInterval(LEDGER_INTERVAL_MS);
    /// The development override (60 s, §9, WP-D3-20 task 3): every interval cut with it is development-labelled.
    pub const DEVELOPMENT: LedgerInterval = LedgerInterval(60_000);

    /// An interval of `ms` milliseconds; `None` unless `ms > 0`.
    #[must_use]
    pub const fn new(ms: i64) -> Option<LedgerInterval> {
        if ms > 0 {
            Some(LedgerInterval(ms))
        } else {
            None
        }
    }

    /// Its length in milliseconds.
    #[must_use]
    pub const fn ms(self) -> i64 {
        self.0
    }

    /// `[t0, t1)` holding `t` (`t0 = floor(t / L) × L`); `None` for a time before the epoch or past i64.
    #[must_use]
    pub fn bounds(self, t: i64) -> Option<(i64, i64)> {
        if t < 0 {
            return None;
        }
        let t0 = t.checked_sub(t.checked_rem(self.0)?)?;
        Some((t0, t0.checked_add(self.0)?))
    }
}

/// One `metering.evidence` event as `read_outbox` returns it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OutboxEvent {
    /// Its outbox partition.
    pub partition: u16,
    /// Its gap-free position in that partition (SEAM-03 §3.12).
    pub commit_order: u64,
    /// The encoded `MeteringEvidence`.
    pub payload: Vec<u8>,
}

/// One class-filtered `read_outbox` batch of a namespace.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Batch {
    /// The frontier the read reached, per partition (SEAM-03 `reached`).
    pub reached: BTreeMap<u16, u64>,
    /// The `metering.evidence` events in `(from, reached]`.
    pub events: Vec<OutboxEvent>,
}

/// A namespace's intake cursors as stored (`IntakeCursor`, §3.24).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Cursors {
    /// Kind 1: `last_applied_order` per partition; absent = 0.
    pub partitions: BTreeMap<u16, u64>,
    /// Kind 2: every stored epoch cursor of each producer in the batch.
    pub producers: BTreeMap<(ProducerId, u64), CheckpointCursor>,
}

/// What a batch adds to one `IntervalUsage` row (§3.12.1): the partial integral (level meters) or the count (counter
/// meters), and the level change.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct UsageDelta {
    /// Base units (byte-ms, version-ms, requests, bytes ...).
    pub quantity: Quantity,
    /// Σ δ of a level meter; 0 for a counter meter.
    pub level_delta: i64,
}

/// A cursor intake stopped (§3.11): it does not advance past `at - 1` until an operator acts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stop {
    /// The cursor.
    pub cursor: CursorKey,
    /// The commit order of the offending event (0 when the whole batch of the partition is refused).
    pub at: u64,
    /// The SEAM-25 error code: `BIL_EVIDENCE_SEQUENCE`, `BIL_EVIDENCE_UNSUPPORTED`, `BIL_EVIDENCE_REJECTED` or
    /// `BIL_ARITHMETIC_OVERFLOW`.
    pub code: &'static str,
    /// Why, for the alarm.
    pub why: &'static str,
}

/// A checkpoint seq waiting for its predecessor (or for the rest of its parts).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Held {
    /// The producer.
    pub producer: ProducerId,
    /// Its packed epoch.
    pub boot_epoch: u64,
    /// The seq.
    pub seq: u64,
    /// The commit order of its first part; partition 0's cursor stays below it.
    pub commit_order: u64,
}

/// What one batch changes, written by CP-023 in one admin transaction (§3.11).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Plan {
    /// New `last_applied_order` of each partition that advanced; also the position to ack.
    pub partitions: BTreeMap<u16, u64>,
    /// Producer-epoch cursors created or advanced.
    pub producers: BTreeMap<(ProducerId, u64), CheckpointCursor>,
    /// One `UsageBatch` per cursor that applied evidence, keyed by that cursor (its key's `to_position` is the body's).
    /// `rows_digest` is empty: CP-023 sets it ([`UsageBatch::digest_input`]) before encoding.
    pub batches: Vec<(CursorKey, UsageBatch)>,
    /// The deltas to add to each open `IntervalUsage` row (the namespace is the caller's).
    pub usage: BTreeMap<UsageKey, UsageDelta>,
    /// Every interval a row of [`Plan::usage`] falls in (its `interval_start_ms`), with `evidence_unqualified`: true when
    /// some evidence the batch applied to it carries a `time_quality` other than Qualified. Intake writes each one's
    /// `IntervalStatus` row (§3.12.2).
    pub intervals: BTreeMap<u64, bool>,
    /// Gaps to append, each under a fresh kernel-drawn `GapRecordId`.
    pub gaps: Vec<GapRecord>,
    /// Reconcile bodies, never applied as a level change: each becomes a `Reconciliation` document (§3.13).
    pub reconciliations: Vec<ReconcileDelta>,
    /// Checkpoints still held at the end of the batch.
    pub held: Vec<Held>,
    /// Stopped cursors.
    pub stopped: Vec<Stop>,
    /// Evidence skipped as already applied: events at or below their partition cursor, checkpoint seqs at or below
    /// their epoch cursor and repeated parts.
    pub duplicates: u64,
}

type Rows = BTreeMap<UsageKey, UsageDelta>;

/// Why an event or seq is not applied.
#[derive(Clone, Copy)]
enum Why {
    Sequence(&'static str),
    Evidence(EvidenceError),
    Overflow,
}

impl Why {
    fn code(self) -> &'static str {
        match self {
            Self::Sequence(_) => "BIL_EVIDENCE_SEQUENCE",
            Self::Evidence(e) => e.code(),
            Self::Overflow => "BIL_ARITHMETIC_OVERFLOW",
        }
    }

    fn text(self) -> &'static str {
        match self {
            Self::Sequence(s)
            | Self::Evidence(EvidenceError::Rejected(s) | EvidenceError::Unsupported(s)) => s,
            Self::Overflow => "a sum leaves i128 or i64",
        }
    }
}

fn rejected(why: &'static str) -> Why {
    Why::Evidence(EvidenceError::Rejected(why))
}

/// Adds `(q, l)` to `rows[key]`.
fn add(rows: &mut Rows, key: UsageKey, q: i128, l: i64) -> Result<(), Why> {
    let e = rows.entry(key).or_default();
    e.quantity = Quantity(e.quantity.0.checked_add(q).ok_or(Why::Overflow)?);
    e.level_delta = e.level_delta.checked_add(l).ok_or(Why::Overflow)?;
    Ok(())
}

/// `dst + src` per key, or `None` if any sum overflows (nothing is written then).
fn summed(dst: &Rows, src: &Rows) -> Option<Vec<(UsageKey, UsageDelta)>> {
    src.iter()
        .map(|(k, d)| {
            let cur = dst.get(k).copied().unwrap_or_default();
            Some((
                *k,
                UsageDelta {
                    quantity: Quantity(cur.quantity.0.checked_add(d.quantity.0)?),
                    level_delta: cur.level_delta.checked_add(d.level_delta)?,
                },
            ))
        })
        .collect()
}

fn id16(v: &[u8], why: &'static str) -> Result<[u8; 16], Why> {
    v.try_into().map_err(|_| rejected(why))
}

fn bucket(v: &[u8]) -> Result<BucketId, Why> {
    BucketId::from_bytes(id16(v, "bucket_id")?).map_err(|_| rejected("zero bucket_id"))
}

fn principal(v: &[u8]) -> Result<PrincipalId, Why> {
    PrincipalId::from_bytes(id16(v, "principal")?).map_err(|_| rejected("zero principal"))
}

fn ordinal(o: u32) -> Result<MeterOrdinal, Why> {
    // evidence::decode admits only catalogue ordinals, which are u16
    u16::try_from(o)
        .map(MeterOrdinal)
        .map_err(|_| Why::Evidence(EvidenceError::Unsupported("meter_ordinal")))
}

/// The interval `[t0, t1)` of `t` with `t0` as the key's u64.
fn interval(iv: LedgerInterval, t: i64) -> Result<(u64, i64), Why> {
    let (t0, t1) = iv.bounds(t).ok_or(rejected("a time before the epoch"))?;
    let start = u64::try_from(t0).map_err(|_| rejected("a time before the epoch"))?;
    Ok((start, t1))
}

/// Level deltas `(meter, δ)` charged to `owner` of `bucket` at `t`: `δ × (t1 − t)` and `δ` (§3.12.1).
fn level_rows(
    rows: &mut Rows,
    iv: LedgerInterval,
    t: i64,
    bucket: BucketId,
    owner: PrincipalId,
    deltas: impl Iterator<Item = (u32, i64)>,
) -> Result<(), Why> {
    // SEAM-25 OD-BIL-17: lifecycle evidence is placed by effective_ms, trusted time at transaction begin
    let (start, t1) = interval(iv, t)?;
    let remaining = i128::from(t1.checked_sub(t).ok_or(Why::Overflow)?);
    for (m, d) in deltas {
        let key = UsageKey {
            interval_start_ms: start,
            meter: ordinal(m)?,
            bucket: Some(bucket),
            principal: PrincipalRef::Principal(owner),
        };
        let q = i128::from(d).checked_mul(remaining).ok_or(Why::Overflow)?;
        add(rows, key, q, d)?;
    }
    Ok(())
}

/// The rows of one non-checkpoint event (none for a body that changes no level); gaps and reconcile bodies go to
/// `plan`.
fn event_rows(plan: &mut Plan, iv: LedgerInterval, ev: &MeteringEvidence) -> Result<Rows, Why> {
    let mut rows = Rows::new();
    match &ev.body {
        Some(Body::Lifecycle(l)) => {
            // SEAM-25 INV-BIL-23 OD-BIL-16: every captured transition, part commits included, is an exact level delta
            // charged to the bucket owner at commit
            level_rows(
                &mut rows,
                iv,
                l.effective_ms,
                bucket(&l.bucket_id)?,
                principal(&l.owner_principal)?,
                l.deltas.iter().map(|d| (d.meter_ordinal, d.delta)),
            )?;
        }
        Some(Body::Transfer(t)) => {
            // SEAM-25 INV-BIL-22: the old owner pays up to effective_ms and the new owner from it; the sum is unchanged
            let b = bucket(&t.bucket_id)?;
            let neg = t
                .levels
                .iter()
                .map(|d| d.delta.checked_neg().map(|n| (d.meter_ordinal, n)))
                .collect::<Option<Vec<_>>>()
                .ok_or(Why::Overflow)?;
            level_rows(
                &mut rows,
                iv,
                t.effective_ms,
                b,
                principal(&t.from_owner)?,
                neg.into_iter(),
            )?;
            level_rows(
                &mut rows,
                iv,
                t.effective_ms,
                b,
                principal(&t.to_owner)?,
                t.levels.iter().map(|d| (d.meter_ordinal, d.delta)),
            )?;
        }
        Some(Body::Boundary(b)) if b.kind == boundary_kind::RESTORED => {
            if !b.levels.is_empty() {
                // SEAM-25 OD-BIL-24: the interim default is (b), no restored levels; levels would need (a)'s rules
                return Err(Why::Evidence(EvidenceError::Unsupported(
                    "Restored levels (OD-BIL-24 (a))",
                )));
            }
            // SEAM-25 INV-BIL-04 OD-BIL-24: storage levels are unknown from the promotion until the §3.13 rebaseline:
            // an open-ended gap, never zero usage
            plan.gaps.push(GapRecord {
                reason: gap_reason::RESTORE_REBASELINE,
                from_ms: b.effective_ms,
                to_ms: 0,
                reset_seen: false,
                producer_id: Vec::new(),
                boot_epoch: 0,
            });
        }
        // Enabled, Disabled, NamespaceClosed: provenance only (the module note says who records the disabled range)
        Some(Body::Boundary(_)) => {}
        Some(Body::Reconcile(r)) => {
            // SEAM-25 INV-BIL-12: a reconcile delta never changes a level; it becomes a proposal
            plan.reconciliations.push(r.clone());
        }
        Some(Body::Counter(_)) => return Err(rejected("a checkpoint outside partition 0")),
        None => return Err(Why::Evidence(EvidenceError::Unsupported("no known body"))),
    }
    Ok(rows)
}

/// The `time_quality` of an evidence body (`evidence::decode` admitted only [`evidence::TIME_QUALITY_CODES`]).
fn body_quality(ev: &MeteringEvidence) -> u32 {
    match &ev.body {
        Some(Body::Lifecycle(b)) => b.time_quality,
        Some(Body::Counter(b)) => b.time_quality,
        Some(Body::Transfer(b)) => b.time_quality,
        Some(Body::Boundary(b)) => b.time_quality,
        Some(Body::Reconcile(b)) => b.time_quality,
        None => 0,
    }
}

/// One checkpoint seq of a producer epoch, gathered from its parts.
struct Group {
    producer: ProducerId,
    boot_epoch: u64,
    seq: u64,
    first_order: u64,
    head: CounterCheckpoint,
    parts: BTreeMap<u32, CounterCheckpoint>,
}

impl Group {
    fn complete(&self) -> bool {
        usize::try_from(self.head.parts).is_ok_and(|n| self.parts.len() == n)
    }

    /// The parts' shared fields agree with the first part's.
    fn same_head(&self, c: &CounterCheckpoint) -> bool {
        let h = &self.head;
        (
            h.producer_kind,
            h.producer_index,
            h.interval_start_ms,
            h.interval_end_ms,
            h.monotonic_elapsed_ms,
            h.time_quality,
            h.r#final,
            h.parts,
            h.topology_generation,
        ) == (
            c.producer_kind,
            c.producer_index,
            c.interval_start_ms,
            c.interval_end_ms,
            c.monotonic_elapsed_ms,
            c.time_quality,
            c.r#final,
            c.parts,
            c.topology_generation,
        )
    }

    fn position(&self) -> CheckpointPosition {
        CheckpointPosition {
            producer: self.producer,
            boot_epoch: self.boot_epoch,
            seq: self.seq,
            interval_start_ms: self.head.interval_start_ms,
        }
    }

    fn held(&self) -> Held {
        Held {
            producer: self.producer,
            boot_epoch: self.boot_epoch,
            seq: self.seq,
            commit_order: self.first_order,
        }
    }

    /// The series of every part, as rows of the checkpoint's interval.
    fn rows(&self, iv: LedgerInterval) -> Result<Rows, Why> {
        let (start, _) = interval(iv, self.head.interval_start_ms)?;
        let mut rows = Rows::new();
        for s in self.parts.values().flat_map(|p| &p.series) {
            let principal = match s.principal_kind {
                PRINCIPAL_KIND_PRINCIPAL => PrincipalRef::Principal(principal(&s.principal_id)?),
                PRINCIPAL_KIND_ANONYMOUS if s.principal_id.is_empty() => PrincipalRef::Anonymous,
                _ => return Err(rejected("series principal_kind/principal_id")),
            };
            let key = UsageKey {
                interval_start_ms: start,
                meter: ordinal(s.meter_ordinal)?,
                bucket: if s.bucket_id.is_empty() {
                    None
                } else {
                    Some(bucket(&s.bucket_id)?)
                },
                principal,
            };
            // SEAM-25 INV-BIL-24 OD-BIL-22: the producer counted each terminal request once at its canonical point,
            // client retries included; intake adds the delta as counted
            add(&mut rows, key, i128::from(s.delta), 0)?;
        }
        Ok(rows)
    }
}

type GroupKey = (ProducerId, u64, u64);

struct Planner<'a> {
    input: &'a Cursors,
    iv: LedgerInterval,
    plan: Plan,
    /// Producer-epoch cursors as the batch moves them.
    work: BTreeMap<(ProducerId, u64), CheckpointCursor>,
    held: BTreeMap<GroupKey, (Group, Rows)>,
    /// Rows per cursor, for its `UsageBatch`.
    cursor_rows: BTreeMap<CursorKey, Rows>,
    /// Partitions that applied at least one event.
    applied: BTreeSet<u16>,
}

impl<'a> Planner<'a> {
    fn stop(&mut self, cursor: CursorKey, at: u64, why: Why) {
        self.plan.stopped.push(Stop {
            cursor,
            at,
            code: why.code(),
            why: why.text(),
        });
    }

    /// Adds `rows` (of evidence with `quality`) to the plan and to `cursor`'s batch, or nothing if a sum overflows.
    fn merge(&mut self, cursor: CursorKey, rows: &Rows, quality: u32) -> Result<(), Why> {
        let own = self.cursor_rows.entry(cursor).or_default();
        let a = summed(&self.plan.usage, rows).ok_or(Why::Overflow)?;
        let b = summed(own, rows).ok_or(Why::Overflow)?;
        own.extend(b);
        self.plan.usage.extend(a);
        for k in rows.keys() {
            // SEAM-25 INV-BIL-33: the interval keeps whether any of its evidence was not on qualified time (STOP-1:
            // evidence::decode admitted only SEAM-06 codes), so closure can label or hold it
            let u = self
                .plan
                .intervals
                .entry(k.interval_start_ms)
                .or_insert(false);
            *u |= quality != time_quality::QUALIFIED;
        }
        Ok(())
    }

    /// The producer's newest epoch cursor (highest `boot_seq`; on a tie, the later `last_interval_end_ms`).
    fn latest(&self, producer: ProducerId) -> Option<CheckpointCursor> {
        self.work
            .range((producer, 0)..=(producer, u64::MAX))
            .map(|(_, c)| *c)
            .max_by_key(|c| (unpack_epoch(c.boot_epoch).0, c.last_interval_end_ms))
    }

    fn gap(&mut self, producer: ProducerId, boot_epoch: u64, from: i64, to: i64, reset: bool) {
        // SEAM-25 INV-BIL-04: a producer's lost evidence is a recorded gap over the uncovered range, never zero usage
        self.plan.gaps.push(GapRecord {
            reason: gap_reason::PRODUCER_RESTART,
            from_ms: from.min(to),
            to_ms: from.max(to),
            reset_seen: reset,
            producer_id: producer.as_bytes().to_vec(),
            boot_epoch,
        });
    }

    /// Applies a complete seq: its rows, then its epoch cursor. On overflow it stays held and its cursor is stopped.
    fn apply(&mut self, g: Group, rows: Rows) -> bool {
        let cursor = CursorKey::Producer {
            producer: g.producer,
            boot_epoch: g.boot_epoch,
        };
        if let Err(why) = self.merge(cursor, &rows, g.head.time_quality) {
            self.stop(cursor, g.first_order, why);
            self.held
                .insert((g.producer, g.boot_epoch, g.seq), (g, rows));
            return false;
        }
        let c = CheckpointCursor {
            producer: g.producer,
            boot_epoch: g.boot_epoch,
            last_applied_seq: g.seq,
            last_interval_end_ms: g.head.interval_end_ms,
            final_seen: g.head.r#final,
        };
        self.work.insert((g.producer, g.boot_epoch), c);
        self.plan.producers.insert((g.producer, g.boot_epoch), c);
        true
    }

    /// Applies the held successors of an epoch's cursor, in seq order.
    fn release_chain(&mut self, producer: ProducerId, boot_epoch: u64) {
        while let Some(next) = self
            .work
            .get(&(producer, boot_epoch))
            .and_then(|c| c.last_applied_seq.checked_add(1))
        {
            let Some((g, rows)) = self.held.remove(&(producer, boot_epoch, next)) else {
                return;
            };
            if !self.apply(g, rows) {
                return;
            }
        }
    }

    /// A checkpoint of `boot_seq` ended the producer's earlier epochs: whatever they still hold is applied, and each
    /// missing run of seqs before it becomes a `producer-restart` gap of its epoch.
    fn end_epochs(&mut self, producer: ProducerId, boot_seq: u32) {
        let ended: Vec<GroupKey> = self
            .held
            .keys()
            .filter(|(p, e, _)| *p == producer && unpack_epoch(*e).0 < boot_seq)
            .copied()
            .collect();
        for key in ended {
            let Some((g, rows)) = self.held.remove(&key) else {
                continue;
            };
            let start = g.head.interval_start_ms;
            match self.work.get(&(producer, g.boot_epoch)).copied() {
                Some(c) if g.seq <= c.last_applied_seq => {
                    self.plan.duplicates = self.plan.duplicates.saturating_add(1)
                }
                Some(c) => {
                    if c.last_applied_seq.checked_add(1) != Some(g.seq) {
                        self.gap(producer, g.boot_epoch, c.last_interval_end_ms, start, false);
                    }
                    self.apply(g, rows);
                }
                None => {
                    // the epoch's first seqs never arrived: the gap runs from the previous epoch's last checkpoint
                    let from = self
                        .latest(producer)
                        .map_or(start, |c| c.last_interval_end_ms);
                    self.gap(producer, g.boot_epoch, from, start, false);
                    self.apply(g, rows);
                }
            }
        }
    }

    /// One complete seq, in partition 0's commit order.
    fn checkpoint(&mut self, g: Group, rows: Rows) {
        let (producer, boot_epoch) = (g.producer, g.boot_epoch);
        if let Some(c) = self.work.get(&(producer, boot_epoch)).copied() {
            // SEAM-25 INV-BIL-03: a seq is applied once, by its durable position (producer, epoch, seq)
            match checkpoint_position(Some(&c), &g.position()) {
                Position::Duplicate => {
                    self.plan.duplicates = self.plan.duplicates.saturating_add(1)
                }
                Position::Apply => {
                    if self.apply(g, rows) {
                        self.release_chain(producer, boot_epoch);
                    }
                }
                _ => {
                    self.held.insert((producer, boot_epoch, g.seq), (g, rows));
                }
            }
            return;
        }
        let (boot_seq, _) = unpack_epoch(boot_epoch);
        if self
            .latest(producer)
            .is_some_and(|l| unpack_epoch(l.boot_epoch).0 < boot_seq)
        {
            self.end_epochs(producer, boot_seq);
        }
        let latest = self.latest(producer);
        let start = g.head.interval_start_ms;
        match checkpoint_position(latest.as_ref(), &g.position()) {
            Position::Apply => {
                if self.apply(g, rows) {
                    self.release_chain(producer, boot_epoch);
                }
            }
            Position::NewEpoch { gap } => {
                if let (Some(span), Some(l)) = (gap, latest) {
                    self.gap(producer, l.boot_epoch, span.from_ms, span.to_ms, false);
                }
                if self.apply(g, rows) {
                    self.release_chain(producer, boot_epoch);
                }
            }
            Position::ResetSeen if g.seq == 1 => {
                // SEAM-25 INV-BIL-04: lost producer state (SEAM-18 OD-TEL-11) is a gap with reset_seen; the new epoch
                // is applied as its own line, never merged into the old one
                if let Some(l) = latest {
                    self.gap(producer, l.boot_epoch, l.last_interval_end_ms, start, true);
                }
                if self.apply(g, rows) {
                    self.release_chain(producer, boot_epoch);
                }
            }
            Position::Duplicate => self.plan.duplicates = self.plan.duplicates.saturating_add(1),
            Position::Hold | Position::ResetSeen | Position::ForeignProducer => {
                self.held.insert((producer, boot_epoch, g.seq), (g, rows));
            }
        }
    }

    /// One partition's events of the batch, in commit order.
    fn partition(&mut self, part: u16, reached: Option<u64>, events: &[&OutboxEvent]) {
        let cursor = CursorKey::Partition(part);
        let cur = self.input.partitions.get(&part).copied().unwrap_or(0);
        // SEAM-25 INV-BIL-03 OD-BIL-11: the class-filtered batch is complete for (cursor, reached]; a frontier or an
        // order that breaks that stops the partition before anything of it is applied
        let Some(reached) = reached else {
            self.stop(cursor, 0, Why::Sequence("events without a frontier"));
            return;
        };
        if reached < cur {
            self.stop(cursor, 0, Why::Sequence("the frontier moved backwards"));
            return;
        }
        if let Some(e) = events.iter().find(|e| e.commit_order > reached) {
            self.stop(
                cursor,
                e.commit_order,
                Why::Sequence("an event above the frontier"),
            );
            return;
        }
        if let Some((a, _)) = events
            .iter()
            .zip(events.iter().skip(1))
            .find(|(a, b)| a.commit_order == b.commit_order)
        {
            self.stop(
                cursor,
                a.commit_order,
                Why::Sequence("two events at one commit_order"),
            );
            return;
        }
        // the cursor's new value, lowered by a stop or a held checkpoint
        let mut limit = reached;
        let mut decoded = Vec::new();
        for e in events {
            if e.commit_order <= cur {
                self.plan.duplicates = self.plan.duplicates.saturating_add(1);
                continue;
            }
            match evidence::decode(&e.payload) {
                Ok(m) => decoded.push((e.commit_order, m)),
                Err(err) => {
                    // SEAM-25 INV-BIL-03: evidence intake cannot read stops its cursor; it is never skipped (§5)
                    self.stop(cursor, e.commit_order, Why::Evidence(err));
                    limit = e.commit_order.saturating_sub(1);
                    break;
                }
            }
        }
        if part == 0 {
            limit = self.checkpoints(&decoded, limit);
        }
        for (order, m) in &decoded {
            if *order > limit {
                break;
            }
            if matches!(m.body, Some(Body::Counter(_))) && part == 0 {
                continue;
            }
            let quality = body_quality(m);
            let applied = event_rows(&mut self.plan, self.iv, m)
                .and_then(|rows| self.merge(cursor, &rows, quality));
            if let Err(why) = applied {
                self.stop(cursor, *order, why);
                limit = order.saturating_sub(1);
                break;
            }
            self.applied.insert(part);
        }
        if limit > cur {
            self.plan.partitions.insert(part, limit);
        }
    }

    /// Partition 0's checkpoints: gathers each seq's parts, runs every complete seq through the cursor rules, and
    /// returns the partition's limit lowered below every seq still held or incomplete.
    fn checkpoints(&mut self, decoded: &[(u64, MeteringEvidence)], mut limit: u64) -> u64 {
        let cursor = CursorKey::Partition(0);
        let mut groups: BTreeMap<GroupKey, Group> = BTreeMap::new();
        for (order, m) in decoded {
            if *order > limit {
                break;
            }
            let Some(Body::Counter(c)) = &m.body else {
                continue;
            };
            let Ok(producer) = id16(&c.producer_id, "producer_id")
                .and_then(|b| ProducerId::from_bytes(b).map_err(|_| rejected("zero producer_id")))
            else {
                self.stop(cursor, *order, rejected("zero producer_id"));
                limit = order.saturating_sub(1);
                break;
            };
            let key = (producer, c.boot_epoch, c.seq);
            let g = groups.entry(key).or_insert_with(|| Group {
                producer,
                boot_epoch: c.boot_epoch,
                seq: c.seq,
                first_order: *order,
                head: CounterCheckpoint {
                    series: Vec::new(),
                    ..c.clone()
                },
                parts: BTreeMap::new(),
            });
            let consistent = g.same_head(c) && g.parts.get(&c.part).is_none_or(|p| p == c);
            if !consistent {
                // SEAM-25 INV-BIL-03: two different bodies for one durable position are refused, never merged
                let first = g.first_order;
                self.stop(cursor, first, rejected("checkpoint parts disagree"));
                limit = first.saturating_sub(1);
                break;
            }
            if g.parts.insert(c.part, c.clone()).is_some() {
                self.plan.duplicates = self.plan.duplicates.saturating_add(1);
            }
        }
        let mut pending = Vec::new();
        for (_, g) in groups {
            if g.first_order > limit {
                continue;
            }
            if !g.complete() {
                let span_end = g
                    .first_order
                    .saturating_add(u64::from(g.head.parts))
                    .saturating_sub(1);
                if span_end <= limit {
                    // the parts of a seq commit together at consecutive orders; a window that holds that whole span
                    // and lacks a part holds a broken checkpoint
                    self.stop(
                        cursor,
                        g.first_order,
                        rejected("a checkpoint part is missing"),
                    );
                    limit = g.first_order.saturating_sub(1);
                } else {
                    self.plan.held.push(g.held());
                }
                continue;
            }
            pending.push(g);
        }
        pending.sort_by_key(|g| g.first_order);
        for g in pending {
            if g.first_order > limit {
                break;
            }
            match g.rows(self.iv) {
                Ok(rows) => self.checkpoint(g, rows),
                Err(why) => {
                    self.stop(cursor, g.first_order, why);
                    limit = g.first_order.saturating_sub(1);
                    break;
                }
            }
        }
        let still: Vec<Held> = self.held.values().map(|(g, _)| g.held()).collect();
        self.plan.held.extend(still);
        self.plan.held.sort_by_key(|h| h.commit_order);
        if let Some(first) = self.plan.held.first() {
            limit = limit.min(first.commit_order.saturating_sub(1));
        }
        limit
    }

    fn finish(mut self) -> Plan {
        for (cursor, rows) in std::mem::take(&mut self.cursor_rows) {
            let (kind, from, to) = match cursor {
                CursorKey::Partition(p) => {
                    let (Some(to), true) =
                        (self.plan.partitions.get(&p), self.applied.contains(&p))
                    else {
                        continue;
                    };
                    (1, self.input.partitions.get(&p).copied().unwrap_or(0), *to)
                }
                CursorKey::Producer {
                    producer,
                    boot_epoch,
                } => {
                    let Some(to) = self.plan.producers.get(&(producer, boot_epoch)) else {
                        continue;
                    };
                    let from = self
                        .input
                        .producers
                        .get(&(producer, boot_epoch))
                        .map_or(0, |c| c.last_applied_seq);
                    (CURSOR_KIND_PRODUCER, from, to.last_applied_seq)
                }
                // the planner never keys rows by the closer cursor
                CursorKey::Closer => continue,
            };
            let rows = rows
                .into_iter()
                .filter_map(|(k, d)| {
                    let (principal_kind, principal_id) = k.principal_fields().ok()?;
                    Some(UsageRow {
                        interval_start_ms: k.interval_start_ms,
                        meter_ordinal: u32::from(k.meter.0),
                        bucket_id: k.bucket.map(|b| b.as_bytes().to_vec()).unwrap_or_default(),
                        principal_kind,
                        principal_id: principal_id
                            .map(|p| p.as_bytes().to_vec())
                            .unwrap_or_default(),
                        quantity: d.quantity.canonical(),
                        level_delta: d.level_delta,
                    })
                })
                .collect();
            self.plan.batches.push((
                cursor,
                UsageBatch {
                    cursor_kind: kind,
                    from_position: from,
                    to_position: to,
                    rows,
                    rows_digest: Vec::new(),
                },
            ));
        }
        self.plan
    }
}

/// Plans one intake batch of a namespace (§3.11): pure, no clock, no I/O.
///
/// `cursors` holds the namespace's partition cursors and every stored epoch cursor of each producer in `batch`;
/// `interval` is [`LedgerInterval::RELEASE`], or [`LedgerInterval::DEVELOPMENT`] on a development run.
#[must_use]
pub fn plan_batch(batch: &Batch, cursors: &Cursors, interval: LedgerInterval) -> Plan {
    let mut p = Planner {
        input: cursors,
        iv: interval,
        plan: Plan::default(),
        work: cursors.producers.clone(),
        held: BTreeMap::new(),
        cursor_rows: BTreeMap::new(),
        applied: BTreeSet::new(),
    };
    let mut by_part: BTreeMap<u16, Vec<&OutboxEvent>> = BTreeMap::new();
    for e in &batch.events {
        by_part.entry(e.partition).or_default().push(e);
    }
    let parts: BTreeSet<u16> = batch
        .reached
        .keys()
        .chain(by_part.keys())
        .copied()
        .collect();
    for part in parts {
        let mut events = by_part.remove(&part).unwrap_or_default();
        events.sort_by_key(|e| e.commit_order);
        p.partition(part, batch.reached.get(&part).copied(), &events);
    }
    p.finish()
}

/// The SEAM-06 `TimeQuality` codes (evidence `time_quality` and the read time's quality).
pub mod time_quality {
    /// Trusted time.
    pub const QUALIFIED: u32 = 1;
    /// Not trusted.
    pub const UNQUALIFIED: u32 = 2;
    /// The development test clock.
    pub const TEST_CLOCK: u32 = 3;
}

/// The grace past an interval's end before its barrier counts (§3.12.2 C1); no override.
pub const CLOSING_GRACE_MS: i64 = 300_000;
/// How long a production interval waits for a silent producer before it closes with a `producer-silent` gap (§3.12.2 C2).
pub const MAX_CLOSE_DELAY_MS: i64 = 86_400_000;
/// [`MAX_CLOSE_DELAY_MS`] of a development run (inside the SEAM-05 §3.28 bound).
pub const MAX_CLOSE_DELAY_DEVELOPMENT_MS: i64 = 3_600_000;

/// The trusted time the closure read answered with (owner ruling R1: the read-time frontier stands in for
/// `recovery_barrier`), as CP-023 decoded it from the SEAM-06 `QualifiedNow`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ReadTime {
    /// Lower bound (UTC epoch ms): the only bound closure uses.
    pub lower_ms: i64,
    /// Upper bound (UTC epoch ms); never used to close.
    pub upper_ms: i64,
    /// [`time_quality`] code.
    pub quality: u32,
    /// The node's development epoch is active.
    pub development: bool,
}

/// A producer's newest epoch cursor in the namespace (older epochs are covered by the restart gaps intake wrote).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProducerProgress {
    /// The producer.
    pub producer: ProducerId,
    /// `last_interval_end_ms` of its newest epoch.
    pub last_interval_end_ms: i64,
    /// That epoch ended with `final`.
    pub final_seen: bool,
}

/// What the closer knows about one interval `[t0, t1)`.
#[derive(Clone, Copy, Debug)]
pub struct CloseInput<'a> {
    /// The read's trusted time; `None` when storage had no qualified time (it cannot close now).
    pub read_time: Option<ReadTime>,
    /// Interval start (UTC epoch ms, >= 0).
    pub t0: i64,
    /// Interval end.
    pub t1: i64,
    /// Each producer's newest epoch cursor.
    pub producers: &'a [ProducerProgress],
    /// A `GapRecord` overlaps the interval.
    pub gap_overlaps: bool,
    /// Some evidence of the interval was not on qualified time ([`Plan::intervals`]).
    pub evidence_unqualified: bool,
    /// A development run (development `LEDGER_INTERVAL_MS`); false in production.
    pub development: bool,
}

/// `IntervalStatus.state` (§3.12.2).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum IntervalState {
    /// Before the barrier.
    Open,
    /// Barrier applied, a condition still missing.
    Closing,
    /// Every condition held, no reason.
    Closed,
    /// Closed with at least one reason.
    ClosedWithGaps,
}

impl IntervalState {
    /// The record's code.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Open => interval_state::OPEN,
            Self::Closing => interval_state::CLOSING,
            Self::Closed => interval_state::CLOSED,
            Self::ClosedWithGaps => interval_state::CLOSED_WITH_GAPS,
        }
    }
}

/// `IntervalStatus.reasons` (§3.12.2), in record order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum CloseReason {
    /// A gap overlaps the interval.
    Gap,
    /// A producer stayed silent past the close delay.
    ProducerSilent,
    /// Reconciliation and the baseline were not run (owner ruling R2).
    ReconciliationNotRun,
    /// Some evidence was not on qualified time.
    TimeUnqualified,
}

impl CloseReason {
    /// The record's code.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Gap => close_reason::GAP,
            Self::ProducerSilent => close_reason::PRODUCER_SILENT,
            Self::ReconciliationNotRun => close_reason::RECONCILIATION_NOT_RUN,
            Self::TimeUnqualified => close_reason::TIME_UNQUALIFIED,
        }
    }
}

/// A closed interval's outcome.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Closure {
    /// Always [`IntervalState::ClosedWithGaps`] in P2 (owner ruling R2).
    pub state: IntervalState,
    /// Ascending, never empty.
    pub reasons: Vec<CloseReason>,
    /// The producers that get a `producer-silent` gap, ascending.
    pub silent_producers: Vec<ProducerId>,
    /// Closed on the development test clock.
    pub development_clock: bool,
    /// A development-run interval.
    pub development_interval: bool,
}

/// The closure decision for one interval (§3.12.2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Decision {
    /// Not closable yet: no trusted read time, or before `t1 + CLOSING_GRACE_MS`.
    Open,
    /// The barrier holds, a condition does not: a producer is incomplete (`time_unqualified` false), or production
    /// evidence is not on qualified time (`time_unqualified` true, which no later read changes).
    Closing {
        /// Held for unqualified evidence time.
        time_unqualified: bool,
    },
    /// Close it.
    Close(Closure),
}

impl Decision {
    /// The rank closure only ever raises: Open 0, Closing 1, Close 2.
    #[must_use]
    pub const fn rank(&self) -> u8 {
        match self {
            Self::Open => 0,
            Self::Closing { .. } => 1,
            Self::Close(_) => 2,
        }
    }

    /// The `IntervalStatus` body for this decision on `input` in `namespace`, the row key's (the barrier time and
    /// closure time are the read time's lower bound).
    #[must_use]
    pub fn status(&self, input: &CloseInput<'_>, namespace: &NamespaceId) -> IntervalStatus {
        let rt = input.read_time;
        let lower = rt.map_or(0, |r| r.lower_ms.max(0));
        let (state, reasons, development_clock, closed_at_ms) = match self {
            Self::Open => (interval_state::OPEN, Vec::new(), false, 0),
            Self::Closing { time_unqualified } => (
                interval_state::CLOSING,
                if *time_unqualified {
                    vec![close_reason::TIME_UNQUALIFIED]
                } else {
                    Vec::new()
                },
                false,
                0,
            ),
            Self::Close(c) => (
                c.state.code(),
                c.reasons.iter().map(|r| r.code()).collect(),
                c.development_clock,
                lower,
            ),
        };
        IntervalStatus {
            state,
            reasons,
            barrier_time_ms: lower,
            time_quality: rt.map_or(0, |r| r.quality),
            evidence_unqualified: input.evidence_unqualified,
            development_clock,
            development_interval: input.development,
            closed_at_ms,
            // SEAM-03 INV-MD-05: (S4.20 P2-2, nv-stx5's Q2) the value carries its key's namespace too
            namespace_id: namespace.as_bytes().to_vec(),
        }
    }
}

/// A closure input the closer must not act on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CloseError {
    /// The read time's quality is not a SEAM-06 code: refused, never defaulted.
    TimeQualityUnknown,
    /// Test-clock time outside an active development epoch.
    TestClockOutsideDevelopment,
    /// `t0 < 0`, `t1 <= t0`, or a deadline past i64.
    Interval,
}

impl CloseError {
    /// The SEAM-25 error code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::TimeQualityUnknown | Self::TestClockOutsideDevelopment => "BIL_TIME_UNQUALIFIED",
            Self::Interval => "BIL_ARITHMETIC_OVERFLOW",
        }
    }
}

/// Decides one interval's closure (§3.12.2 C1-C4 under owner rulings R1, R2 and R3 revised). Pure: no clock, no I/O.
///
/// - C1: `read_time.lower_ms >= t1 + CLOSING_GRACE_MS`, never the upper bound; no read time, or an Unqualified one
///   (storage omits it), is Open.
/// - C4: production evidence not on qualified time stays Closing `time_unqualified`. Qualified read time closes (a
///   development run adds only `development_interval`); test-clock time closes with `development_clock` only inside an
///   active development epoch and is refused outside one.
/// - C2: every producer's newest epoch reached `t1` or ended `final`; past `t1 + MAX_CLOSE_DELAY_MS` the missing ones
///   become `silent_producers` and the interval closes.
/// - C3 (R2): reconciliation is not run, so a close is always ClosedWithGaps `reconciliation-not-run`.
///
/// # Errors
/// [`CloseError`].
pub fn close_decision(input: &CloseInput<'_>) -> Result<Decision, CloseError> {
    let (t0, t1) = (input.t0, input.t1);
    if t0 < 0 || t1 <= t0 {
        return Err(CloseError::Interval);
    }
    let Some(rt) = input.read_time else {
        // SEAM-25 INV-BIL-33: no trusted time, no barrier: the closer waits, never closes early
        return Ok(Decision::Open);
    };
    // SEAM-25 INV-BIL-33: only Qualified or test-clock time closes; an unknown code is refused, never defaulted
    let development_clock = match rt.quality {
        time_quality::QUALIFIED => false,
        time_quality::UNQUALIFIED => return Ok(Decision::Open),
        time_quality::TEST_CLOCK if rt.development => true,
        time_quality::TEST_CLOCK => return Err(CloseError::TestClockOutsideDevelopment),
        _ => return Err(CloseError::TimeQualityUnknown),
    };
    let barrier = t1
        .checked_add(CLOSING_GRACE_MS)
        .ok_or(CloseError::Interval)?;
    if rt.lower_ms < barrier {
        return Ok(Decision::Open);
    }
    let production = !input.development && !development_clock;
    if production && input.evidence_unqualified {
        // SEAM-25 INV-BIL-33: production usage on unqualified time is never closed (owner ruling R3)
        return Ok(Decision::Closing {
            time_unqualified: true,
        });
    }
    let silent: BTreeSet<ProducerId> = input
        .producers
        .iter()
        .filter(|p| !p.final_seen && p.last_interval_end_ms < t1)
        .map(|p| p.producer)
        .collect();
    if !silent.is_empty() {
        let delay = if input.development {
            MAX_CLOSE_DELAY_DEVELOPMENT_MS
        } else {
            MAX_CLOSE_DELAY_MS
        };
        let deadline = t1.checked_add(delay).ok_or(CloseError::Interval)?;
        if rt.lower_ms < deadline {
            return Ok(Decision::Closing {
                time_unqualified: false,
            });
        }
    }
    // SEAM-25 INV-BIL-33: a close states every missing condition (INV-BIL-04); R2: never Closed without reconciliation
    let mut reasons = Vec::new();
    if input.gap_overlaps {
        reasons.push(CloseReason::Gap);
    }
    if !silent.is_empty() {
        reasons.push(CloseReason::ProducerSilent);
    }
    reasons.push(CloseReason::ReconciliationNotRun);
    if input.evidence_unqualified {
        reasons.push(CloseReason::TimeUnqualified);
    }
    Ok(Decision::Close(Closure {
        state: IntervalState::ClosedWithGaps,
        reasons,
        silent_producers: silent.into_iter().collect(),
        development_clock,
        development_interval: input.development,
    }))
}

/// `level_open × (t1 − t0)`: a level series' integral over `[t0, t1)` (§3.12.1), exact and checked.
///
/// # Errors
/// [`BilError::ArithmeticOverflow`] when `t1 < t0` or the product leaves i128.
pub fn integrate(level_open: i128, t0: i64, t1: i64) -> Result<i128, BilError> {
    // SEAM-25 INV-BIL-39: exact i128 integration; an overflow is an error, never a wrapped or saturated quantity
    let duration = i128::from(t1)
        .checked_sub(i128::from(t0))
        .ok_or(BilError::ArithmeticOverflow)?;
    if duration < 0 {
        return Err(BilError::ArithmeticOverflow);
    }
    level_open
        .checked_mul(duration)
        .ok_or(BilError::ArithmeticOverflow)
}
