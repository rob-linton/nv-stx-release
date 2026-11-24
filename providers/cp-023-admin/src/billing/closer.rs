//! S4.20 P2-4: CP-023's interval closer (SEAM-25 §3.12.2 under owner rulings R1-R3, the SEAM-03 owner nv-stx5's Q1-Q3,
//! the SEAM-06 owner nv-stx8's Q5 and the SEAM-16 owner nv-stx6's Q7 conditions, all of 19 November 2026). [`run`] is
//! called by the intake after each namespace's intake, in the same tick, and keeps no state of its own: every row it
//! reads or writes is storage's (INV-BIL-26).
//!
//! **When.** Only on a read that covered every partition and applied all of it (the intake's `covered`), and only with
//! a read time that decodes through SEAM-06's [`ReadTime::from_wire`]. An absent or refused read time closes nothing
//! this pass (nv-stx6 condition 2, nv-stx5 (c)); the read time serves interval closure only (nv-stx8 (d)), compared
//! only through [`QualifiedNow::definitely_reached`](nv_stx_locks::time::QualifiedNow::definitely_reached) of
//! `t1 + CLOSING_GRACE_MS`, never the upper bound and never extrapolated (nv-stx8 (b), (f)).
//!
//! **What.** From the closer cursor (`0x14` kind 3; absent: the namespace's first `0x17` row), up to
//! [`MAX_CLOSES_PER_TICK`] intervals in order, each through `close_decision` with the producers' newest-epoch cursors,
//! the overlapping `0x1A` gaps, the row's `evidence_unqualified` and the development-run flag. The walk stops at the
//! first interval that does not close.
//!
//! **A production closure** (`development_clock` false) of `[t0, t1)`:
//! - level meters: for every `0x18` LevelCarry of a level meter not yet carried through `t0`, and every series of the
//!   interval's exact `0x16` prefix reads `t0 ‖ meter ‖ namespace`, adds `integrate(L_open, t0, t1)` to the series'
//!   IntervalUsage row and sets its carry to `L_close = L_open + Σδ` with `through = t0`, both in one commit. A
//!   prefix read cut at its cap, or a negative `L_close`, defers the interval (it stays Closing, one WARN);
//! - (S4.20 P5a, XO G2; SEAM-25 §3.12.3) the carry fold: the namespace's correction sequence `S` (BillingSystem
//!   `tenant ‖ "INV-UC" ‖ namespace`) is read, and the index rows past the lowest `corrections_seq` of its carries are
//!   scanned (at most [`MAX_UNFOLDED_CORRECTIONS`], else the interval is deferred; (c4, review MED-1) the index holds
//!   level corrections only, so the tick's counter-only corrections never count against it). Each level correction
//!   (a reconciliation's, anonymous, of a bucket and a level meter) not yet in its bucket's anonymous carry enters that carry's `L_close` (δ
//!   takes effect from the next interval's opening level; this interval integrates `L_open` as before), that series is
//!   written even at level 0, and every carry the close writes records `corrections_seq = S`. A carry is therefore
//!   rewritten when `S` moved even if its level did not. Only the closer writes carries; no route does;
//! - producer-silent: one `0x1A` GapRecord per silent producer, its ID one of the tick's lent IDs; too few lent IDs
//!   defers the interval;
//! - the last commit CASes the `0x17` row (closed, its reasons, `closed_at_ms` = the read time's lower bound), the
//!   closer cursor (to `t1`) and the silent gaps together, so a race closes once: a lost CAS stops the namespace for
//!   this tick and the next tick retries from a fresh read. A carry already through `t0` is skipped, so a close cut
//!   short after its first commits resumes without counting twice.
//!
//! **A development-clock closure** (TestClock read time with the development flag) writes only the `0x17` row (labelled
//! `development_clock`) and guards the closer cursor without moving it: no level integration and no gap record, so
//! nothing derived from it reaches billing. On production time (the read time's development flag clear) such a row
//! counts as not closed: the closer re-evaluates it and CAS-replaces it with a production closure, the one permitted
//! replace of a closed-state row (INV-BIL-32 covers production closures); it integrates the levels then, once.

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_billing::Quantity;
use nv_stx_billing::ledger::{
    self, CLOSING_GRACE_MS, CloseInput, Decision, LedgerInterval, ProducerProgress, close_decision,
    integrate, unpack_epoch,
};
use nv_stx_billing::meter::{Aggregation, CATALOGUE_V1};
use nv_stx_billing::records::{
    self, CloserCursor, CursorKey, GAP_RECORD_SCHEMA_ID, GapRecord, INTAKE_CURSOR_SCHEMA_ID,
    INTERVAL_STATUS_SCHEMA_ID, INTERVAL_USAGE_SCHEMA_ID, IntervalStatus, IntervalUsage,
    LEVEL_CARRY_SCHEMA_ID, LevelCarry, gap_reason, interval_state,
};
use nv_stx_locks::time::{ReadTime, ReadTimeRefusal, TimeQuality, UnixMillis};
use nv_stx_metadata::key::read_header;
use nv_stx_mgmt_api::provider_records::{
    CommitAnswer, ConsumerReadTime, MAX_COMMIT_WRITES, MAX_RECORDS_READ, OPERATION_RECORDS_COMMIT,
    OPERATION_RECORDS_READ, RecordRow, RecordWrite, RecordsCommit, RecordsRead, RecordsReadAnswer,
    WriteKind, hex, unhex,
};
use nv_stx_types::id::{NamespaceId, ProducerId};

use super::intake::{
    COMMIT_BYTES, CURSOR_PAGE, FAMILY_CARRY, FAMILY_CURSOR, FAMILY_GAP, FAMILY_STATUS,
    FAMILY_USAGE, Halt, MAX_CURSOR_PAGES, NamespaceRun, StatusRow, WRITE_OVERHEAD, closed_state,
    encode_cursor, encode_gap, to_json,
};
use super::reconcile_route::MAX_UNFOLDED_CORRECTIONS;
use nv_stx_billing::ledger::PRINCIPAL_KIND_ANONYMOUS;

/// Most intervals one tick closes per namespace.
pub(crate) const MAX_CLOSES_PER_TICK: usize = 4;

/// One level series of the namespace: its meter, bucket and principal (all-zero = none, as in the keys).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Series {
    meter: u16,
    bucket: [u8; 16],
    principal: [u8; 16],
}

/// A stored `0x18` row.
struct Carry {
    body: LevelCarry,
    revision: u64,
}

/// A stored `0x16` row of the interval being closed.
struct Usage {
    key: Vec<u8>,
    body: IntervalUsage,
    principal_kind: u8,
    revision: u64,
}

/// What one namespace's pass did (its INFO line).
#[derive(Default)]
struct Pass {
    closed: u64,
    deferred: u64,
    /// Why nothing was attempted, when nothing was.
    skipped: &'static str,
}

/// One interval's outcome.
enum Step {
    /// Closed (its last commit landed).
    Closed,
    /// Left as it is (Open, Closing, or a condition the closer cannot act on): the walk ends.
    Stop,
    /// Left Closing on a deferral: the walk ends.
    Deferred,
}

/// The closer's pass over one namespace (module docs).
pub(super) fn run(
    ns: &mut NamespaceRun<'_>,
    covered: bool,
    read_time: Option<&ConsumerReadTime>,
    gap_ids: &mut Vec<[u8; 16]>,
) -> Result<(), Halt> {
    let mut pass = Pass::default();
    let outcome = if !covered {
        pass.skipped = "the read did not cover the namespace";
        Ok(())
    } else {
        match read_time.map(decode) {
            None => {
                // SEAM-25 INV-BIL-33: (nv-stx6 condition 2, nv-stx5 (c)) no qualified time: no closure this pass
                pass.skipped = "no read time";
                Ok(())
            }
            Some(Err(why)) => {
                pass.skipped = "the read time was refused";
                tracing::warn!(
                    provider = "cp-023",
                    namespace = %hex(&ns.namespace),
                    why = %why,
                    "billing closer: the read time does not decode; no closure this pass"
                );
                Ok(())
            }
            Some(Ok(rt)) => close_pass(ns, &rt, gap_ids, &mut pass),
        }
    };
    ns.report.closed = ns.report.closed.saturating_add(pass.closed);
    ns.report.close_deferred = ns.report.close_deferred.saturating_add(pass.deferred);
    tracing::info!(
        provider = "cp-023",
        namespace = %hex(&ns.namespace),
        closed = pass.closed,
        deferred = pass.deferred,
        skipped = pass.skipped,
        "billing closer: namespace pass"
    );
    outcome
}

/// The read time a consumer read carried.
fn decode(t: &ConsumerReadTime) -> Result<ReadTime, ReadTimeRefusal> {
    // SEAM-06 INV-LK-51: decoded only through ReadTime::from_wire: every rule re-checked, an unknown quality refused
    let bytes = unhex(&t.qualified_now).ok_or(ReadTimeRefusal::Malformed)?;
    ReadTime::from_wire(&bytes, t.quality, t.development)
}

/// The billing view of `rt` that `close_decision` takes.
fn bil_time(rt: &ReadTime) -> ledger::ReadTime {
    ledger::ReadTime {
        lower_ms: rt.now().lower().as_millis(),
        upper_ms: rt.now().upper().as_millis(),
        quality: u32::from(rt.quality().code()),
        development: rt.development(),
    }
}

/// A gap that overlaps `[t0, t1)` (`to_ms` 0 = open-ended); the usage route counts gaps by the same rule (P2-6).
pub(super) fn overlaps(g: &GapRecord, t0: i64, t1: i64) -> bool {
    g.from_ms < t1 && (g.to_ms == 0 || g.to_ms > t0 || (g.to_ms == g.from_ms && g.to_ms >= t0))
}

/// The level meters (`TimeIntegralOfLevel`), in ordinal order.
fn level_meters() -> Vec<u16> {
    CATALOGUE_V1
        .iter()
        .filter(|r| r.aggregation == Aggregation::TimeIntegralOfLevel)
        .map(|r| r.ordinal.0)
        .collect()
}

/// Each producer's newest epoch cursor (highest `boot_seq`; on a tie, the later `last_interval_end_ms`, as the
/// ledger's) and that epoch.
fn newest(cursors: &ledger::Cursors) -> Vec<(ProducerProgress, u64)> {
    let mut out: BTreeMap<ProducerId, (ProducerProgress, u64, (u32, i64))> = BTreeMap::new();
    for (&(producer, epoch), c) in &cursors.producers {
        let rank = (unpack_epoch(epoch).0, c.last_interval_end_ms);
        let p = ProducerProgress {
            producer,
            last_interval_end_ms: c.last_interval_end_ms,
            final_seen: c.final_seen,
        };
        match out.get(&producer) {
            Some((_, _, r)) if *r >= rank => {}
            _ => {
                out.insert(producer, (p, epoch, rank));
            }
        }
    }
    out.into_values().map(|(p, e, _)| (p, e)).collect()
}

fn none_if_zero(id: &[u8; 16]) -> Option<&[u8; 16]> {
    id.iter().any(|b| *b != 0).then_some(id)
}

fn closer_pass_start(ns: &NamespaceRun<'_>) -> Result<Option<i64>, Halt> {
    // the namespace's first 0x17 row: its interval is the first the closer considers when no cursor is stored
    let body = RecordsRead {
        family: FAMILY_STATUS,
        namespace_id: hex(&ns.namespace),
        keys: None,
        prefix: Some(hex(&ns.namespace)),
        after: None,
        limit: 1,
    };
    let a: RecordsReadAnswer = ns.call(OPERATION_RECORDS_READ, to_json(&body)?)?;
    match a.rows.first() {
        None => Ok(None),
        Some(row) => Ok(Some(status_start(ns, row)?.0)),
    }
}

/// A `0x17` row's interval start and body.
fn status_start(ns: &NamespaceRun<'_>, row: &RecordRow) -> Result<(i64, IntervalStatus), Halt> {
    let bad = Halt::Failed("an IntervalStatus row that does not decode");
    let mut full = ns.header(FAMILY_STATUS)?;
    full.extend_from_slice(&unhex(&row.key).ok_or(Halt::Failed("a status key that is not hex"))?);
    let (_, mut r) = read_header(&full).map_err(|_| Halt::Failed("a status key"))?;
    if r.id().ok() != Some(ns.namespace) {
        return Err(Halt::Failed("an IntervalStatus of another namespace"));
    }
    let start = r.u64().map_err(|_| Halt::Failed("a status key"))?;
    r.finish().map_err(|_| Halt::Failed("a status key"))?;
    let body = records::decode_interval_status(
        &unhex(&row.value).ok_or(Halt::Failed("a status value that is not hex"))?,
    )
    .map_err(|_| bad)?;
    // SEAM-03 INV-MD-05: (nv-stx5's Q2) the value names its key's namespace
    if body.namespace_id != ns.namespace {
        return Err(Halt::Failed("an IntervalStatus of another namespace"));
    }
    let start = i64::try_from(start).map_err(|_| Halt::Failed("an interval start past i64"))?;
    Ok((start, body))
}

/// Every row of `family` under the namespace (prefix = its ID), paged.
fn read_all(ns: &NamespaceRun<'_>, family: u8) -> Result<Vec<RecordRow>, Halt> {
    let mut out = Vec::new();
    let mut after = None;
    for _ in 0..MAX_CURSOR_PAGES {
        let body = RecordsRead {
            family,
            namespace_id: hex(&ns.namespace),
            keys: None,
            prefix: Some(hex(&ns.namespace)),
            after: after.take(),
            limit: CURSOR_PAGE,
        };
        let a: RecordsReadAnswer = ns.call(OPERATION_RECORDS_READ, to_json(&body)?)?;
        out.extend(a.rows);
        match a.next {
            Some(n) => after = Some(n),
            None => return Ok(out),
        }
    }
    Err(Halt::Failed("more rows than one closer pass reads"))
}

/// The namespace's GapRecords (also (S4.20 P5a c3) the intake's OD-BIL-24 check of a reconcile body).
pub(super) fn read_gaps(ns: &NamespaceRun<'_>) -> Result<Vec<GapRecord>, Halt> {
    read_all(ns, FAMILY_GAP)?
        .iter()
        .map(|row| {
            let body = unhex(&row.value).ok_or(Halt::Failed("a gap value that is not hex"))?;
            records::decode_gap_record(&body).map_err(|_| Halt::Failed("a GapRecord body"))
        })
        .collect()
}

/// The namespace's LevelCarry rows by series.
fn read_carries(ns: &NamespaceRun<'_>) -> Result<BTreeMap<Series, Carry>, Halt> {
    let header = ns.header(FAMILY_CARRY)?;
    let mut out = BTreeMap::new();
    for row in read_all(ns, FAMILY_CARRY)? {
        let bad = |_| Halt::Failed("a LevelCarry key");
        let mut full = header.clone();
        full.extend_from_slice(
            &unhex(&row.key).ok_or(Halt::Failed("a carry key that is not hex"))?,
        );
        let (_, mut r) = read_header(&full).map_err(bad)?;
        if r.id().ok() != Some(ns.namespace) {
            return Err(Halt::Failed("a LevelCarry of another namespace"));
        }
        let bucket = r.id_or_zero().map_err(bad)?.unwrap_or([0; 16]);
        let principal = r.id_or_zero().map_err(bad)?.unwrap_or([0; 16]);
        let meter = r.u16().map_err(bad)?;
        r.finish().map_err(bad)?;
        let body = records::decode_level_carry(
            &unhex(&row.value).ok_or(Halt::Failed("a carry value that is not hex"))?,
        )
        .map_err(|_| Halt::Failed("a LevelCarry body"))?;
        // SEAM-03 INV-MD-05: (nv-stx5's Q2) the value names its key's namespace
        if body.namespace_id != ns.namespace {
            return Err(Halt::Failed("a LevelCarry of another namespace"));
        }
        out.insert(
            Series {
                meter,
                bucket,
                principal,
            },
            Carry {
                body,
                revision: row.revision,
            },
        );
    }
    Ok(out)
}

/// (S4.20 P5a, XO G2) What one production close folds into the carries.
struct Fold {
    /// The namespace's correction sequence read: every carry the close writes records it.
    seq: u64,
    /// Per series (a bucket's anonymous series of a level meter), Σ `level_delta` of its corrections past its carry's
    /// `corrections_seq`; a series is here, even at 0, when it has any.
    pending: BTreeMap<Series, i64>,
}

/// (S4.20 P5a, XO G2; module docs) The fold of a production close of the interval at `start`: the correction sequence
/// read, and the index rows past the lowest `corrections_seq` of the namespace's carries (every correction at or below
/// it is already in its own series' carry), at most [`MAX_UNFOLDED_CORRECTIONS`] level corrections (the index has no
/// row for a counter-only one); more defers the interval (`None`, one WARN), never a fold of part of them.
fn fold_of(
    ns: &NamespaceRun<'_>,
    carries: &BTreeMap<Series, Carry>,
    meters: &[u16],
    start: u64,
) -> Result<Option<Fold>, Halt> {
    let seq = ns.read_sequence()?.value;
    // SEAM-25 INV-BIL-39: a carry never folds past the sequence (storage refuses that write); one read ahead of it here
    // was written by another node's closer after this read: a lost race, retried by the next tick from fresh reads
    if carries.values().any(|c| c.body.corrections_seq > seq) {
        return Err(Halt::Conflict);
    }
    let from = carries
        .values()
        .map(|c| c.body.corrections_seq)
        .min()
        .unwrap_or(0);
    // SEAM-25 INV-BIL-39: (S4.20 P5a c4, review MED-1) the bound counts the index rows past `from`, level corrections
    // only: the tick's counter-only corrections move the sequence but have no index row, so they never strand a close
    let Some(index) = ns.read_index(from, seq, MAX_UNFOLDED_CORRECTIONS)? else {
        tracing::warn!(
            provider = "cp-023",
            namespace = %hex(&ns.namespace),
            interval_start_ms = start,
            folded_through = from,
            corrections_seq = seq,
            "billing closer: more unfolded level corrections than one close reads; the interval stays Closing"
        );
        return Ok(None);
    };
    let mut pending: BTreeMap<Series, i64> = BTreeMap::new();
    for (at, e) in index {
        let Some(meter) = u16::try_from(e.meter_ordinal)
            .ok()
            .filter(|m| meters.contains(m))
        else {
            continue;
        };
        if e.level_delta == 0 {
            continue;
        }
        // SEAM-25 INV-BIL-32: a correction links to a production-closed interval, all of them before the one closing
        if e.interval_start_ms > start {
            return Err(Halt::Failed(
                "a level correction past the interval being closed",
            ));
        }
        let s = Series {
            meter,
            bucket: <[u8; 16]>::try_from(e.bucket_id.as_slice()).unwrap_or([0; 16]),
            principal: [0; 16],
        };
        if carries
            .get(&s)
            .is_some_and(|c| at <= c.body.corrections_seq)
        {
            continue;
        }
        let p = pending.entry(s).or_insert(0);
        *p = p
            .checked_add(e.level_delta)
            .ok_or(Halt::Failed("a folded level past i64"))?;
    }
    Ok(Some(Fold { seq, pending }))
}

/// The interval's IntervalUsage rows of level meter `meter` (one exact-prefix read `start ‖ meter ‖ namespace`); `None`
/// when the read came back cut at its cap.
fn read_usage(
    ns: &NamespaceRun<'_>,
    start: u64,
    meter: u16,
) -> Result<Option<BTreeMap<Series, Usage>>, Halt> {
    let mut prefix = Vec::with_capacity(26);
    prefix.extend_from_slice(&start.to_be_bytes());
    prefix.extend_from_slice(&meter.to_be_bytes());
    prefix.extend_from_slice(&ns.namespace);
    // SEAM-03 INV-MD-02: (nv-stx5's Q3) the tick reads 0x16 only under exactly interval ‖ meter ‖ namespace, no cursor
    let body = RecordsRead {
        family: FAMILY_USAGE,
        namespace_id: hex(&ns.namespace),
        keys: None,
        prefix: Some(hex(&prefix)),
        after: None,
        limit: MAX_RECORDS_READ,
    };
    let a: RecordsReadAnswer = ns.call(OPERATION_RECORDS_READ, to_json(&body)?)?;
    if a.next.is_some() {
        // SEAM-25 INV-BIL-33: (owner ruling, P2-2) a prefix read cut at its cap may not hold every series: no close
        tracing::warn!(
            provider = "cp-023",
            namespace = %hex(&ns.namespace),
            interval_start_ms = start,
            meter = meter,
            series = a.rows.len(),
            "billing closer: the interval's level series exceed one read; it stays Closing"
        );
        return Ok(None);
    }
    let header = ns.header(FAMILY_USAGE)?;
    let mut out = BTreeMap::new();
    for row in a.rows {
        let bad = |_| Halt::Failed("an IntervalUsage key");
        let mut full = header.clone();
        full.extend_from_slice(
            &unhex(&row.key).ok_or(Halt::Failed("a usage key that is not hex"))?,
        );
        let (_, mut r) = read_header(&full).map_err(bad)?;
        if r.u64().map_err(bad)? != start || r.u16().map_err(bad)? != meter {
            return Err(Halt::Failed("an IntervalUsage row outside its prefix"));
        }
        if r.id().ok() != Some(ns.namespace) {
            return Err(Halt::Failed("an IntervalUsage of another namespace"));
        }
        let bucket = r.id_or_zero().map_err(bad)?.unwrap_or([0; 16]);
        let principal_kind = r.byte().map_err(bad)?;
        let principal = r.id_or_zero().map_err(bad)?.unwrap_or([0; 16]);
        r.finish().map_err(bad)?;
        let body = records::decode_interval_usage(
            &unhex(&row.value).ok_or(Halt::Failed("a usage value that is not hex"))?,
        )
        .map_err(|_| Halt::Failed("an IntervalUsage body"))?;
        out.insert(
            Series {
                meter,
                bucket,
                principal,
            },
            Usage {
                key: full,
                body,
                principal_kind,
                revision: row.revision,
            },
        );
    }
    Ok(Some(out))
}

/// The first interval at or after `t0` that is no development-clock closure (a test-clock pass skips them: they are
/// closed for the development run, and the closer cursor never moves over one).
fn skip_development_closures(ns: &NamespaceRun<'_>, t0: i64, ms: i64) -> Result<i64, Halt> {
    let mut t = t0;
    let mut after = match t0.checked_sub(1).and_then(|p| u64::try_from(p).ok()) {
        Some(p) => {
            let mut a = ns.namespace.to_vec();
            a.extend_from_slice(&p.to_be_bytes());
            Some(hex(&a))
        }
        None => None,
    };
    for _ in 0..MAX_CURSOR_PAGES {
        let body = RecordsRead {
            family: FAMILY_STATUS,
            namespace_id: hex(&ns.namespace),
            keys: None,
            prefix: Some(hex(&ns.namespace)),
            after: after.take(),
            limit: CURSOR_PAGE,
        };
        let a: RecordsReadAnswer = ns.call(OPERATION_RECORDS_READ, to_json(&body)?)?;
        for row in &a.rows {
            let (start, s) = status_start(ns, row)?;
            if start != t || !(closed_state(&s) && s.development_clock) {
                return Ok(t);
            }
            t = t
                .checked_add(ms)
                .ok_or(Halt::Failed("an interval past i64"))?;
        }
        match a.next {
            Some(n) => after = Some(n),
            None => return Ok(t),
        }
    }
    Err(Halt::Failed(
        "more development-clock closures than one closer pass reads",
    ))
}

fn close_pass(
    ns: &NamespaceRun<'_>,
    rt: &ReadTime,
    gap_ids: &mut Vec<[u8; 16]>,
    pass: &mut Pass,
) -> Result<(), Halt> {
    let stored = ns.read_cursors()?;
    let producers = newest(&stored.cursors);
    let mut gaps = read_gaps(ns)?;
    let ms = ns.interval.ms();
    let start = match stored.closer {
        Some((c, _)) => c.closed_through_ms,
        None => match closer_pass_start(ns)? {
            Some(s) => s,
            None => {
                pass.skipped = "no interval to close";
                return Ok(());
            }
        },
    };
    if ns.interval.bounds(start) != start.checked_add(ms).map(|t1| (start, t1)) {
        return Err(Halt::Failed(
            "the closer cursor is off an interval boundary",
        ));
    }
    let mut t0 = if rt.quality() == TimeQuality::TestClock {
        skip_development_closures(ns, start, ms)?
    } else {
        start
    };
    // each round closes one interval or ends the walk
    for _ in 0..MAX_CLOSES_PER_TICK {
        let t1 = t0
            .checked_add(ms)
            .ok_or(Halt::Failed("an interval past i64"))?;
        match close_one(ns, rt, t0, t1, &producers, &mut gaps, gap_ids)? {
            Step::Closed => pass.closed = pass.closed.saturating_add(1),
            Step::Stop => break,
            Step::Deferred => {
                pass.deferred = pass.deferred.saturating_add(1);
                break;
            }
        }
        t0 = t1;
    }
    Ok(())
}

/// A stored closer cursor and its revision.
type StoredCloser = Option<(CloserCursor, u64)>;

/// The closer cursor's whole key, its stored value and revision.
fn read_closer_cursor(ns: &NamespaceRun<'_>) -> Result<(Vec<u8>, StoredCloser), Halt> {
    let key = ns.cursor_key(&CursorKey::Closer)?;
    let row = ns
        .point_read(FAMILY_CURSOR, std::slice::from_ref(&key))?
        .pop()
        .ok_or(Halt::Failed("a named key unanswered"))?;
    if row.absent {
        return Ok((key, None));
    }
    let body = unhex(&row.value).ok_or(Halt::Failed("a cursor value that is not hex"))?;
    let c = records::decode_intake_cursor(&body).map_err(|_| Halt::Failed("a cursor body"))?;
    let cc = CloserCursor::from_record(&c).map_err(|_| Halt::Failed("a closer cursor body"))?;
    Ok((key, Some((cc, row.revision))))
}

/// The `0x17` row of `row` set to `body`: insert if absent, replace at its revision.
fn status_write(row: &StatusRow, body: &IntervalStatus) -> Result<RecordWrite, Halt> {
    let bytes = records::encode_interval_status(body)
        .map_err(|_| Halt::Failed("an IntervalStatus body"))?;
    NamespaceRun::cas(
        &row.key,
        INTERVAL_STATUS_SCHEMA_ID,
        &bytes,
        row.stored.as_ref().map(|(_, r)| *r),
    )
}

fn commit(ns: &NamespaceRun<'_>, writes: Vec<RecordWrite>) -> Result<(), Halt> {
    let body = RecordsCommit { writes, ack: None };
    let _: CommitAnswer = ns.call(OPERATION_RECORDS_COMMIT, to_json(&body)?)?;
    Ok(())
}

/// Leaves the interval Closing: writes the row as Closing unless it already is with the same reasons (or it is a
/// development-clock closure awaiting its production re-close, which only a production closure replaces).
fn stay_closing(
    ns: &NamespaceRun<'_>,
    row: &StatusRow,
    closing: &Decision,
    input: &CloseInput<'_>,
    namespace: &NamespaceId,
) -> Result<(), Halt> {
    let body = closing.status(input, namespace);
    match &row.stored {
        Some((s, _)) if closed_state(s) => return Ok(()),
        Some((s, _)) if s.state == interval_state::CLOSING && s.reasons == body.reasons => {
            return Ok(());
        }
        _ => {}
    }
    commit(ns, vec![status_write(row, &body)?])
}

fn write_bytes(w: &RecordWrite) -> usize {
    w.key
        .len()
        .saturating_add(w.value.len())
        .saturating_add(WRITE_OVERHEAD)
}

/// The level-series writes of a production close of `[t0, t1)`, one group (usage row, carry) per series; `None` to
/// defer (a capped prefix read or a negative level).
fn level_groups(
    ns: &NamespaceRun<'_>,
    t0: i64,
    t1: i64,
) -> Result<Option<Vec<Vec<RecordWrite>>>, Halt> {
    let start = u64::try_from(t0).map_err(|_| Halt::Failed("an interval before the epoch"))?;
    let meters = level_meters();
    let carries = read_carries(ns)?;
    let mut usage: BTreeMap<Series, Usage> = BTreeMap::new();
    for m in &meters {
        match read_usage(ns, start, *m)? {
            Some(rows) => usage.extend(rows),
            None => return Ok(None),
        }
    }
    let Some(fold) = fold_of(ns, &carries, &meters, start)? else {
        return Ok(None);
    };
    let series: BTreeSet<Series> = carries
        .keys()
        .filter(|s| meters.contains(&s.meter))
        .chain(usage.keys())
        .chain(fold.pending.keys())
        .copied()
        .collect();
    let mut groups = Vec::new();
    for s in series {
        let carry = carries.get(&s);
        if carry.is_some_and(|c| c.body.through_interval_start_ms >= start) {
            // SEAM-25 INV-BIL-39: carried through this interval by an earlier commit of a close cut short: its
            // integral is already in the row, never added twice (its unfolded corrections stay past its
            // corrections_seq, where a reader counts them)
            continue;
        }
        let l_open = carry.map_or(0, |c| c.body.level);
        let u = usage.get(&s);
        let delta = u.map_or(0, |u| u.body.level_delta);
        // SEAM-25 INV-BIL-39: (S4.20 P5a, XO G2; §3.12.3) the corrections not yet in this series' carry enter its
        // closing level, the opening level of the next interval; this interval integrates L_open as before
        let folded = fold.pending.get(&s).copied();
        let l_close = l_open
            .checked_add(delta)
            .and_then(|l| l.checked_add(folded.unwrap_or(0)))
            .ok_or(Halt::Failed("a level past i64"))?;
        if l_close < 0 {
            // SEAM-25 INV-BIL-39: a negative level is a data error (a reconciliation discrepancy), never clamped and
            // never a negative charge: the interval stays Closing
            tracing::warn!(
                provider = "cp-023",
                namespace = %hex(&ns.namespace),
                interval_start_ms = start,
                meter = s.meter,
                "billing closer: a level series closes below zero; the interval stays Closing"
            );
            return Ok(None);
        }
        // (S4.20 P5a) a series with corrections to fold is written even at level 0, so its carry records the fold
        if carry.is_none() && l_close == 0 && folded.is_none() {
            continue;
        }
        if carry.is_some_and(|c| c.body.corrections_seq >= fold.seq)
            && l_open == 0
            && delta == 0
            && folded.is_none()
        {
            continue;
        }
        let principal_kind = match (carry, u, folded) {
            (Some(c), _, _) => c.body.principal_kind,
            (None, Some(u), _) => u32::from(u.principal_kind),
            // (S4.20 P5a) a level correction is its bucket's anonymous series' (a reconciliation's)
            (None, None, Some(_)) => PRINCIPAL_KIND_ANONYMOUS,
            (None, None, None) => continue,
        };
        let mut group = Vec::with_capacity(2);
        // SEAM-25 INV-BIL-39: exact i128 integration of the opening level over the interval
        let q = integrate(i128::from(l_open), t0, t1)
            .map_err(|_| Halt::Failed("a level integral leaves i128"))?;
        if q != 0 {
            let (key, mut body, revision) = match u {
                Some(u) => (u.key.clone(), u.body.clone(), Some(u.revision)),
                None => (
                    usage_key(ns, start, &s, principal_kind)?,
                    IntervalUsage::zero(),
                    None,
                ),
            };
            body.add(Quantity(q), 0)
                .map_err(|_| Halt::Failed("an IntervalUsage sum overflows"))?;
            let bytes = records::encode_interval_usage(&body)
                .map_err(|_| Halt::Failed("an IntervalUsage body"))?;
            group.push(NamespaceRun::cas(
                &key,
                INTERVAL_USAGE_SCHEMA_ID,
                &bytes,
                revision,
            )?);
        }
        let carry_body = LevelCarry {
            level: l_close,
            principal_kind,
            through_interval_start_ms: start,
            namespace_id: ns.namespace.to_vec(),
            // SEAM-25 INV-BIL-39: (S4.20 P5a, XO G2) every correction of this series up to the sequence read is in
            // `level` now (folded here or before); never below the stored value (storage refuses that)
            corrections_seq: fold.seq.max(carry.map_or(0, |c| c.body.corrections_seq)),
        };
        let bytes = records::encode_level_carry(&carry_body)
            .map_err(|_| Halt::Failed("a LevelCarry body"))?;
        group.push(NamespaceRun::cas(
            &carry_key(ns, &s)?,
            LEVEL_CARRY_SCHEMA_ID,
            &bytes,
            carry.map(|c| c.revision),
        )?);
        groups.push(group);
    }
    Ok(Some(groups))
}

fn usage_key(
    ns: &NamespaceRun<'_>,
    start: u64,
    s: &Series,
    principal_kind: u32,
) -> Result<Vec<u8>, Halt> {
    let namespace = ns.namespace;
    let kind = u8::try_from(principal_kind).map_err(|_| Halt::Failed("a usage principal kind"))?;
    ns.key(FAMILY_USAGE, |k| {
        let bad = |_| Halt::Failed("a usage key ID");
        k.u64(start).u16(s.meter);
        k.id(&namespace)
            .map_err(bad)?
            .id_or_zero(none_if_zero(&s.bucket))
            .map_err(bad)?
            .u8(kind)
            .id_or_zero(none_if_zero(&s.principal))
            .map_err(bad)?;
        Ok(())
    })
}

fn carry_key(ns: &NamespaceRun<'_>, s: &Series) -> Result<Vec<u8>, Halt> {
    let namespace = ns.namespace;
    ns.key(FAMILY_CARRY, |k| {
        let bad = |_| Halt::Failed("a carry key ID");
        k.id(&namespace)
            .map_err(bad)?
            .id_or_zero(none_if_zero(&s.bucket))
            .map_err(bad)?
            .id_or_zero(none_if_zero(&s.principal))
            .map_err(bad)?
            .u16(s.meter);
        Ok(())
    })
}

/// Packs `groups` (never split) and then `last` into commits of at most 256 writes and [`COMMIT_BYTES`]; `last`
/// travels in the final one.
fn pack(
    groups: Vec<Vec<RecordWrite>>,
    last: Vec<RecordWrite>,
) -> Result<Vec<Vec<RecordWrite>>, Halt> {
    let size = |ws: &[RecordWrite]| {
        ws.iter()
            .map(write_bytes)
            .fold(0usize, usize::saturating_add)
    };
    let fits = |into: &[RecordWrite], g: &[RecordWrite]| {
        into.len() + g.len() <= MAX_COMMIT_WRITES
            && size(into).saturating_add(size(g)) <= COMMIT_BYTES
    };
    if !fits(&[], &last) {
        return Err(Halt::Failed(
            "an interval's closing records exceed one commit",
        ));
    }
    let mut commits: Vec<Vec<RecordWrite>> = Vec::new();
    let mut open: Vec<RecordWrite> = Vec::new();
    for g in groups.into_iter().chain(std::iter::once(last)) {
        if !fits(&open, &g) {
            commits.push(std::mem::take(&mut open));
        }
        open.extend(g);
    }
    commits.push(open);
    Ok(commits)
}

/// One interval `[t0, t1)` (module docs).
fn close_one(
    ns: &NamespaceRun<'_>,
    rt: &ReadTime,
    t0: i64,
    t1: i64,
    producers: &[(ProducerProgress, u64)],
    gaps: &mut Vec<GapRecord>,
    gap_ids: &mut Vec<[u8; 16]>,
) -> Result<Step, Halt> {
    // SEAM-25 INV-BIL-33: (owner ruling R1; nv-stx8 (b), (f)) C1 only as the read's qualified lower bound having
    // definitely reached t1 + CLOSING_GRACE_MS, never the upper bound, never extrapolated with local elapsed time
    let barrier = u64::try_from(CLOSING_GRACE_MS)
        .ok()
        .and_then(|g| UnixMillis::from_millis(t1).checked_add_ms(g));
    if !barrier.is_some_and(|b| rt.now().definitely_reached(b)) {
        return Ok(Step::Stop);
    }
    let start = u64::try_from(t0).map_err(|_| Halt::Failed("an interval before the epoch"))?;
    let namespace =
        NamespaceId::from_bytes(ns.namespace).map_err(|_| Halt::Failed("a namespace ID"))?;
    let row = ns
        .read_status(&BTreeSet::from([start]))?
        .remove(&start)
        .ok_or(Halt::Failed("a named key unanswered"))?;
    let mut reclose = false;
    if let Some((s, _)) = &row.stored
        && closed_state(s)
    {
        if !s.development_clock {
            return Err(Halt::Failed(
                "a closed interval at or past the closer cursor",
            ));
        }
        if rt.development() {
            // a development-clock closure counts as closed while the read time is development time; on a qualified
            // development read it waits for production time, so no later interval closes over its levels
            if rt.quality() != TimeQuality::TestClock {
                tracing::warn!(
                    provider = "cp-023",
                    namespace = %hex(&ns.namespace),
                    interval_start_ms = start,
                    "billing closer: a development-clock closure waits for production time"
                );
            }
            return Ok(Step::Stop);
        }
        // SEAM-25 INV-BIL-32: (nv-stx5's Q1 (b), nv-stx8's Q5 (c)) on production time a development-clock closure
        // counts as not closed: re-evaluated, and replaced only by a production closure
        reclose = true;
    }
    let progress: Vec<ProducerProgress> = producers.iter().map(|(p, _)| *p).collect();
    let input = CloseInput {
        read_time: Some(bil_time(rt)),
        t0,
        t1,
        producers: &progress,
        gap_overlaps: gaps.iter().any(|g| overlaps(g, t0, t1)),
        evidence_unqualified: row
            .stored
            .as_ref()
            .is_some_and(|(s, _)| s.evidence_unqualified),
        development: ns.interval == LedgerInterval::DEVELOPMENT,
    };
    let decision = match close_decision(&input) {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(
                provider = "cp-023",
                namespace = %hex(&ns.namespace),
                interval_start_ms = start,
                code = e.code(),
                "billing closer: the closure input is refused; the interval is left as it is"
            );
            return Ok(Step::Stop);
        }
    };
    let closure = match &decision {
        Decision::Open => return Ok(Step::Stop),
        Decision::Closing { .. } => {
            if !reclose {
                stay_closing(ns, &row, &decision, &input, &namespace)?;
            }
            return Ok(Step::Stop);
        }
        Decision::Close(c) => c.clone(),
    };
    let deferred = Decision::Closing {
        time_unqualified: false,
    };
    let (cursor_key, cursor) = read_closer_cursor(ns)?;
    let mut groups = Vec::new();
    let mut last = Vec::new();
    let mut new_gaps = Vec::new();
    let through = if closure.development_clock {
        // SEAM-25 INV-BIL-33: (owner ruling, P2-3) a development-clock closure writes only its status row: no level
        // integration and no gap, so a production re-close integrates exactly once; the cursor is guarded, unmoved
        cursor.map_or(t0, |(c, _)| c.closed_through_ms)
    } else {
        if cursor.is_some_and(|(c, _)| c.closed_through_ms != t0) {
            return Err(Halt::Failed("a production close off the closer cursor"));
        }
        match level_groups(ns, t0, t1)? {
            Some(g) => groups = g,
            None => {
                if !reclose {
                    stay_closing(ns, &row, &deferred, &input, &namespace)?;
                }
                return Ok(Step::Deferred);
            }
        }
        if closure.silent_producers.len() > gap_ids.len() {
            // SEAM-02 INV-DM-24: a producer-silent gap takes a lent ID only; none left defers the interval
            tracing::info!(
                provider = "cp-023",
                namespace = %hex(&ns.namespace),
                interval_start_ms = start,
                silent = closure.silent_producers.len(),
                lent = gap_ids.len(),
                "billing closer: producer-silent gaps past the lent IDs; the interval stays Closing"
            );
            if !reclose {
                stay_closing(ns, &row, &deferred, &input, &namespace)?;
            }
            return Ok(Step::Deferred);
        }
        for p in &closure.silent_producers {
            let Some((pp, epoch)) = producers.iter().find(|(pp, _)| pp.producer == *p) else {
                return Err(Halt::Failed("a silent producer without a cursor"));
            };
            // SEAM-25 INV-BIL-04: a silent producer's missing evidence is a recorded gap, never zero usage
            let g = GapRecord {
                reason: gap_reason::PRODUCER_SILENT,
                from_ms: pp.last_interval_end_ms.clamp(t0, t1),
                to_ms: t1,
                reset_seen: false,
                producer_id: p.as_bytes().to_vec(),
                boot_epoch: *epoch,
            };
            // SEAM-02 INV-DM-24: the gap's ID is one the host's kernel lent to this tick, never derived from the gap
            let id = gap_ids.remove(0);
            last.push(NamespaceRun::write(
                &ns.gap_key(&id)?,
                GAP_RECORD_SCHEMA_ID,
                &encode_gap(&g)?,
                WriteKind::Insert,
                None,
            )?);
            new_gaps.push(g);
        }
        t1
    };
    // SEAM-25 INV-BIL-32: the closed row, the closer cursor and the silent gaps CAS together in the last commit
    let status = decision.status(&input, &namespace);
    last.push(status_write(&row, &status)?);
    let cursor_body = encode_cursor(
        &CloserCursor {
            closed_through_ms: through,
        }
        .to_record(),
    )?;
    last.push(NamespaceRun::cas(
        &cursor_key,
        INTAKE_CURSOR_SCHEMA_ID,
        &cursor_body,
        cursor.map(|(_, r)| r),
    )?);
    for c in pack(groups, last)? {
        commit(ns, c)?;
    }
    gaps.extend(new_gaps);
    Ok(Step::Closed)
}
