//! S4.20 P1b-3b2: CP-023's billing intake, run by the host's tick (SEAM-25 §3.11; the SEAM-17 co-owner nv-stx's
//! conditions 3 and 5, the SEAM-03 owner nv-stx5's C1 amendment, the SEAM-02 owner nv-stx's and the SEAM-16 owner
//! nv-stx6's lent-ID rulings, all of 18-19 November 2026). [`tick`] is the whole of one tick; it keeps no ledger of its
//! own (INV-BIL-26): every row it reads or writes is storage's, through the agent's host method `0x0101`.
//!
//! Every nested call is a `metadata.dispatch` carrying the tick's request ID, principal and deadline, no idempotency
//! binding and no authority, as the agent's relay requires. One tick:
//!
//! 1. `outbox.consumer_namespaces` (consumer `cp023.metering`), paged, at most [`MAX_NAMESPACES_PER_TICK`] namespaces;
//!    the rest wait for the next tick, from the remembered exclusive cursor.
//! 2. For each namespace (chain `[Tenant, Namespace]`):
//!    - `records.read` of family 0x14, every cursor row of the namespace (prefix = its `namespace_id`), paged, each
//!      kept with its revision;
//!    - `outbox.consumer_read` (classes `[metering.evidence]`, at most 1000 events and 1 MiB);
//!    - per partition page, in order: a [`Batch`] of that one partition, its [`Cursors`] and `plan_batch` with the
//!      interval; then the plan's commits (below). Storage never answers `cp023.metering` a `feed_gap` (S4.20 review
//!      H1): the trim holds its class, so past a trimmed prefix of other classes its read resumes at the first
//!      retained event, and a page whose first event lies past the cursor is planned and acked like any other. A
//!      page with `feed_gap` is a defensive path only: warned (one WARN per partition per tick, no retry loop inside
//!      the tick) and left open, since the read answers no resume point to move a cursor to with its GapRecord;
//!    - (S4.20 P2-4) the closer (`super::closer`), when the read covered every partition and applied all of it.
//! 3. One INFO with namespaces, events, commits and conflicts. No audit row (the nested writes are the dispatch
//!    audit path's, condition 2).
//!
//! **Gap IDs.** A GapRecord's ID is one of the tick's `lent_ids` (kind 0x009B), drawn by the host's kernel, never
//! derived from the gap (SEAM-02 INV-DM-24). When a plan needs more than the lent IDs left, the batch is cut before the
//! event that needs it: the cursor stops before it and the next tick re-plans it with a fresh batch.
//!
//! **Reconciliations (S4.20 P5a c3, SEAM-25 §3.11 and §3.13, CT-BIL-41 intake half).** A SEAM-21 `ReconcileDelta`
//! (reconcile body) changes no level and writes no `0x1B` row (INV-BIL-12): it becomes one Reconciliation document
//! (BillingDocument `0x1E` doc_kind 4, key `tenant ‖ 0x1E ‖ 4 ‖ namespace_id ‖ reconciliation_id`) under one of the
//! tick's lent ReconciliationIds (kind 0x009A, at most 4 per tick: XO ruling 24 Nov (0x009A tick lend, ≤4)), in the
//! partition's group, so in the commit of the cursor CAS that applies its evidence position: a replay of the batch
//! skips the event as applied and writes nothing new. The document records its source (the QuotaReconciliationId,
//! generation, effective_ms and bucket), the read's trusted time (0 when unqualified) and the correction sequence as
//! its commit leaves it (`corrections_seq`, XO G1), and proposes one correction per reconciled meter whose drift sums
//! to non-zero: `(meter, bucket, the interval holding effective_ms, δ = drift)`, levels 0. A drift entry of any other
//! meter is malformed evidence, refused by `evidence::decode` (the cursor stops, `BIL_EVIDENCE_REJECTED`). OD-BIL-24
//! (b): when a restore-rebaseline gap of the namespace (stored, or in the same plan) starts after effective_ms, the
//! document is written with no proposal. More reconcile bodies than the lent IDs left cut the batch before the first
//! one past them, as a gap does (one INFO per partition), and the next tick takes them. The proposals apply only
//! through the reconciliation accept, the same path as a route-created reconciliation's (disabled until M1).
//!
//! **Commits.** The plan becomes groups, one per cursor: the cursor's CAS row (replace at its read revision, or insert
//! if absent), its UsageBatch inserts, its GapRecord inserts (a producer's gaps with that producer's cursors, the rest
//! with the partition cursor) and the IntervalUsage deltas of its batch rows. Producer groups come first and the
//! partition's group last, so an evidence position never leaves the outbox before the cursor that applied it is
//! stored. Groups are packed in that order into commits of at most 256 writes and about 1 MiB; a group never splits,
//! and the ack (the partition's new cursor: below every held checkpoint, so the MIN over the applied cursors) travels
//! only in the commit that carries the partition cursor, the last. Before each commit the IntervalUsage rows its
//! deltas touch are point-read (`records.read` keys, an absent key an explicit absent row) and written replace-at-
//! revision with the delta added, or insert-if-absent from zero.
//!
//! **Conflicts.** A commit refused `MD_CONFLICT` (another node's tick won its CAS), or one whose outcome is unknown,
//! stops the namespace for this tick with one WARN; nothing is re-applied on top of it. The next tick re-reads.
//!
//! **Intake guard (S4.20 P2-3, SEAM-25 §3.12.2).** The plan's intervals (`Plan::intervals`) have their `0x17`
//! IntervalStatus rows point-read twice: once after planning the whole page, and once with each commit's IntervalUsage
//! rows.
//! - (S4.20 P2-5, SEAM-25 §3.12.3) A PRODUCTION-closed row (Closed or ClosedWithGaps, not labelled
//!   `development_clock`) takes late evidence as **UsageCorrections**: each batch row of the interval (one series of
//!   one cursor's batch) that moves anything becomes one insert-only `0x1B` row under a lent `UsageCorrectionId` (kind
//!   0x009C, never derived), linked to the closed interval, in the same commit as that cursor's CAS; the cursors and the
//!   ack move past the evidence, and no closed IntervalUsage or IntervalStatus row is written (INV-BIL-32). Each commit
//!   re-reads the row and refuses the whole commit unless it is still production-closed ([`correction_allowed`]:
//!   production closures are monotonic, so the check-then-write has no race; Open, Closing, a development-clock closure
//!   and an absent row are refused). Too few lent correction IDs cut the page before the event, as a hold (below).
//! - (S4.20 P5a, XO G1/G2 of 24 November 2026) [`NamespaceRun::correction_inserts`] is the ONE correction writer, for
//!   the tick and for the reconciliation accept alike: a commit inserting n corrections numbers them s + 1 ..= s + n
//!   and, (c4, review MED-1) for each LEVEL correction (nonzero `level_delta`; the tick's are all counter-only), also
//!   inserts one BillingSystem `0x1F` kind-2 index row `tenant ‖ namespace ‖ seq` at its number (its interval, ID,
//!   meter, bucket and level δ, for the closer's fold and the reconciliation's ledger level; the index is sparse and
//!   its readers scan it, so their bound counts level corrections only), and moves the namespace's kind-1
//!   sequence `tenant ‖ "INV-UC" ‖ namespace` from s to s + n by compare-and-set from the value it read in the same
//!   commit (an insert when absent). Storage refuses any other move, a move without its rows and rows without the move
//!   (`provider_records::correction_seq`); two writers in one namespace CAS the same row, so one commits. Corrections
//!   stored before P5a have no index row and are not counted (development data only).
//! - A development-clock closure off production time, a production closure past the tick's lent correction IDs, or
//!   level-meter evidence for a production closure ([`level_late`]: its carry into later intervals is P3) **holds** its
//!   interval: the page is cut, as for a gap past the lent IDs, before the first event whose plan touches
//!   it. Nothing of that interval is applied, the events before it still are, and the cursors and the ack stay below
//!   it. The event stays durably in the outbox and every later read returns it (XO Q10 condition 1). Each held interval
//!   gets one WARN per tick, with its start and a count (condition 3), and no closed row is ever written (condition 2,
//!   INV-BIL-32).
//! - Every commit carries the row of each interval its IntervalUsage rows fall in, in the same transaction as its
//!   cursor CAS. An absent row is inserted Open. An Open or Closing row is replaced at its read revision: its
//!   `evidence_unqualified` turns true if the plan's does, and never back. The replace also stands guard when nothing
//!   changes, so a closer that closed the row since the read makes this commit lose its CAS. One commit and one close
//!   cannot both win. A row closed between the two reads stops the namespace as a lost race; the next tick holds.
//! - A development-clock closure read on production time (the read time present and not development) is not a hold: it
//!   counts as Open and is not written here (the closer re-closes it, P2-4).

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_billing::Quantity;
use nv_stx_billing::evidence::ReconcileDelta;
use nv_stx_billing::ledger::{
    Batch, CheckpointCursor, Cursors, LedgerInterval, OutboxEvent, Plan, plan_batch,
};
use nv_stx_billing::meter::{Aggregation, MeterOrdinal, by_ordinal};
use nv_stx_billing::records::{
    self, BILLING_DOCUMENT_SCHEMA_ID, BILLING_SYSTEM_KIND_CORRECTION_INDEX,
    BILLING_SYSTEM_KIND_INVOICE_NUMBER, BILLING_SYSTEM_SCHEMA_ID, BillingDocument, BillingSystem,
    CURSOR_KIND_PARTITION, CURSOR_KIND_PRODUCER, CloserCursor, CorrectionIndexEntry, CursorKey,
    DOC_KIND_RECONCILIATION, GAP_RECORD_SCHEMA_ID, GapRecord, INTAKE_CURSOR_SCHEMA_ID,
    INTERVAL_STATUS_SCHEMA_ID, INTERVAL_USAGE_SCHEMA_ID, IntakeCursor, IntervalStatus,
    IntervalUsage, MAX_RECONCILIATION_PROPOSALS, ProposedCorrection, ReconciliationBody,
    USAGE_BATCH_SCHEMA_ID, USAGE_CORRECTION_SCHEMA_ID, UsageBatch, UsageCorrection, UsageKey,
    correction_index_key, correction_sequence_key, gap_reason, interval_state,
};
use nv_stx_metadata::authority::correction_index_prefix;
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::{AdminScope, KeyBuf, read_header};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse, ScopeKind, ScopeRef};
use nv_stx_mgmt_api::provider_records::{
    CommitAnswer, ConsumerAck, ConsumerNamespaces, ConsumerRead, ConsumerReadAnswer,
    MAX_COMMIT_WRITES, MAX_READ_EVENTS, MAX_RECORDS_READ, NamespacePair, NamespacesAnswer,
    OPERATION_CONSUMER_NAMESPACES, OPERATION_CONSUMER_READ, OPERATION_RECORDS_COMMIT,
    OPERATION_RECORDS_READ, PartitionPage, RecordRow, RecordWrite, RecordsCommit, RecordsRead,
    RecordsReadAnswer, TickBody, WriteKind, hex, unhex,
};
use nv_stx_types::id::{
    GapRecordKind, IdKind, ProducerId, ReconciliationKind, UsageCorrectionKind,
};
use serde::de::DeserializeOwned;

use crate::security_profile::{Forwarded, MetadataForward};

/// The consumer the intake reads and acks (storage's static table pins it to cp-023 and `metering.evidence`).
pub const CONSUMER: &str = "cp023.metering";
/// The one class the intake reads (SEAM-25 INV-BIL-29).
pub const CLASS: &str = "metering.evidence";
/// Most namespaces one tick works on; the rest wait for the next tick.
pub const MAX_NAMESPACES_PER_TICK: usize = 64;
/// The read's byte bound: the dispatch's 1 MiB (storage takes 128 KiB..=4 MiB).
pub const READ_BYTES: u64 = 1 << 20;
/// Most rows one cursor read page asks for, and most pages one namespace's cursor read takes.
pub(super) const CURSOR_PAGE: u32 = 256;
pub(super) const MAX_CURSOR_PAGES: usize = 64;
/// Most IntervalUsage keys one point read names (well inside the read's 256 rows and 1 MiB).
const USAGE_KEYS_PER_READ: usize = 64;
/// The bytes one commit body may take (the dispatch request bound is 1 MiB; JSON and hex leave this margin).
pub(super) const COMMIT_BYTES: usize = 900 << 10;
/// What one write costs of [`COMMIT_BYTES`] besides its hex key and value.
pub(super) const WRITE_OVERHEAD: usize = 96;
/// What one IntervalUsage write costs (its key, value and overhead, hex).
const USAGE_WRITE_BYTES: usize = 512;

pub(super) const FAMILY_CURSOR: u8 = 0x14;
const FAMILY_BATCH: u8 = 0x15;
pub(super) const FAMILY_USAGE: u8 = 0x16;
pub(super) const FAMILY_STATUS: u8 = 0x17;
pub(super) const FAMILY_CARRY: u8 = 0x18;
pub(super) const FAMILY_GAP: u8 = 0x1A;
/// (S4.20 P2-5) The ADMINISTRATIVE UsageCorrection family (not the namespace-domain `0x1B` NodeWindow): written ONLY by
/// [`NamespaceRun::correction_write`] (through [`NamespaceRun::correction_inserts`], which the intake and (S4.20 P4b2)
/// the reconciliation accept route share), read by the usage route.
pub(super) const FAMILY_CORRECTION: u8 = 0x1B;
/// (S4.20 P5a) BillingSystem (system scope): the namespace's correction sequence counter and index rows, written only
/// beside their corrections by [`NamespaceRun::correction_inserts`].
pub(super) const FAMILY_SYSTEM: u8 = super::invoice_route::FAMILY_SYSTEM;
/// (S4.20 P5a c3) BillingDocument (tenant scope): the tick writes only intake-made reconciliations (doc_kind 4), each
/// under a ReconciliationId lent to that tick.
const FAMILY_DOCUMENT: u8 = 0x1E;

/// (S4.20 P5a c3) What one intake-made Reconciliation document costs of [`COMMIT_BYTES`]: its key and body (two
/// proposals at most), hex, with overhead.
const RECONCILIATION_WRITE_BYTES: usize = 2048;
/// (S4.20 P5a c3) The two meters a SEAM-21 `ReconcileDelta` drifts (SEAM-25 §3.13: `storage.versions` has no ADM
/// counter).
const RECONCILED_METERS: [&str; 2] = ["storage.logical_retained", "storage.staged"];

/// The IDs the host's kernel lent this tick, by kind, shared by its namespaces in order; an ID is used once and an
/// unused one is dropped with the tick (module docs).
#[derive(Debug, Default)]
pub(super) struct LentPools {
    /// GapRecordIds (0x009B).
    pub(super) gaps: Vec<[u8; 16]>,
    /// (S4.20 P2-5) UsageCorrectionIds (0x009C).
    corrections: Vec<[u8; 16]>,
    /// (S4.20 P5a c3; XO ruling 24 Nov (0x009A tick lend, ≤4)) ReconciliationIds (0x009A), at most 4 per tick.
    reconciliations: Vec<[u8; 16]>,
}

impl LentPools {
    fn of(body: &[u8]) -> Self {
        Self {
            gaps: lent_gap_ids(body),
            corrections: lent_ids(body, <UsageCorrectionKind as IdKind>::KIND_CODE),
            reconciliations: lent_ids(body, <ReconciliationKind as IdKind>::KIND_CODE),
        }
    }

    /// `(gaps, corrections, reconciliations)` left.
    fn avail(&self) -> (usize, usize, usize) {
        (
            self.gaps.len(),
            self.corrections.len(),
            self.reconciliations.len(),
        )
    }
}

/// The intake's state across ticks: the namespace cursor and the interval.
#[derive(Debug)]
pub struct Intake {
    /// The exclusive namespace cursor of the next tick's first page (`None`: from the start).
    after: Option<NamespacePair>,
    interval: LedgerInterval,
}

impl Intake {
    /// The production intake: the release interval, one hour (SEAM-25 OD-BIL-03).
    #[must_use]
    pub const fn new() -> Self {
        Self::with_interval(LedgerInterval::RELEASE)
    }

    /// An intake over `interval`: [`LedgerInterval::DEVELOPMENT`] (60 s) on a development run, whose every interval is
    /// development-labelled (SEAM-25 §9). CP-023 has no configuration, so the product build uses [`Self::new`].
    #[must_use]
    pub const fn with_interval(interval: LedgerInterval) -> Self {
        Self {
            after: None,
            interval,
        }
    }
}

impl Default for Intake {
    fn default() -> Self {
        Self::new()
    }
}

/// What one tick did (its INFO line).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TickReport {
    /// Namespaces worked on.
    pub namespaces: u64,
    /// Events read in namespaces that did not stop on a conflict.
    pub events: u64,
    /// Commits that succeeded.
    pub committed: u64,
    /// Namespaces stopped by a lost CAS or an unknown outcome.
    pub conflicts: u64,
    /// Partitions whose batch was cut before a gap, or (S4.20 P5a c3) a reconcile body, past the lent IDs.
    pub deferred: u64,
    /// (S4.20 P5a c3) Reconciliation documents the intake wrote from SEAM-21 `ReconcileDelta` bodies.
    pub reconciliations: u64,
    /// Partition pages answered with `feed_gap`, left open.
    pub feed_gaps: u64,
    /// Cursors the plans stopped (`BIL_EVIDENCE_*`).
    pub stopped: u64,
    /// Evidence skipped as already applied.
    pub duplicates: u64,
    /// Events left in the outbox behind a closed interval's hold (module docs).
    pub held: u64,
    /// (S4.20 P2-4) Intervals the closer closed ([`super::closer`]).
    pub closed: u64,
    /// (S4.20 P2-4) Intervals the closer left Closing on a deferral (a capped series read, a negative level, no lent
    /// gap ID left).
    pub close_deferred: u64,
}

/// Why a namespace stops for this tick.
#[derive(Debug)]
pub(super) enum Halt {
    /// A commit lost its CAS (`MD_CONFLICT`): another tick won.
    Conflict,
    /// A call's outcome is unknown.
    Unknown,
    /// A call was refused (the code) or not sent.
    Refused(String),
    /// Something this side cannot read or build.
    Failed(&'static str),
}

impl Halt {
    /// The WARN's reason: a code or a fixed text, never a key or a value.
    fn reason(&self) -> &str {
        match self {
            Self::Conflict => "MD_CONFLICT",
            Self::Unknown => "outcome unknown",
            Self::Refused(code) => code,
            Self::Failed(why) => why,
        }
    }
}

/// One tick (module docs) over `forward`, as the tick `request` (`provider.tick`) names it.
pub fn tick(
    state: &mut Intake,
    request: &DispatchRequest,
    forward: &dyn MetadataForward,
) -> TickReport {
    let mut report = TickReport::default();
    // the tick's lent GapRecordIds (0x009B), (S4.20 P2-5) UsageCorrectionIds (0x009C) and (S4.20 P5a c3)
    // ReconciliationIds (0x009A), shared by its namespaces in order
    let mut lent = LentPools::of(&request.body);
    let namespaces = match list(state, request, forward) {
        Ok(n) => n,
        Err(h) => {
            tracing::warn!(
                provider = "cp-023",
                reason = h.reason(),
                "billing intake: the namespace list failed; no intake this tick"
            );
            return report;
        }
    };
    for (tenant, namespace) in namespaces {
        report.namespaces = report.namespaces.saturating_add(1);
        let mut ns = NamespaceRun {
            request,
            forward,
            tenant,
            namespace,
            interval: state.interval,
            report: TickReport::default(),
            production: false,
            read_ms: 0,
            held: BTreeMap::new(),
        };
        let outcome = ns.run(&mut lent);
        ns.warn_held();
        // an interval the closer closed before a later stop stays closed: it counts in every outcome
        report.closed = report.closed.saturating_add(ns.report.closed);
        ns.report.closed = 0;
        match outcome {
            Ok(()) => merge(&mut report, &ns.report),
            Err(Halt::Conflict | Halt::Unknown) => {
                // SEAM-25 INV-BIL-03: (nv-stx's condition 3) another tick won the CAS, or the outcome is unknown: this
                // namespace stops for this tick, counts nothing and is re-read from a fresh read next tick
                report.conflicts = report.conflicts.saturating_add(1);
                report.committed = report.committed.saturating_add(ns.report.committed);
                report.reconciliations = report
                    .reconciliations
                    .saturating_add(ns.report.reconciliations);
                report.held = report.held.saturating_add(ns.report.held);
                tracing::warn!(
                    provider = "cp-023",
                    namespace = %hex(&namespace),
                    "billing intake: a commit lost its CAS or its outcome is unknown; the namespace waits for the next tick"
                );
            }
            Err(h) => {
                report.committed = report.committed.saturating_add(ns.report.committed);
                report.reconciliations = report
                    .reconciliations
                    .saturating_add(ns.report.reconciliations);
                report.held = report.held.saturating_add(ns.report.held);
                tracing::warn!(
                    provider = "cp-023",
                    namespace = %hex(&namespace),
                    reason = h.reason(),
                    "billing intake: the namespace stopped for this tick"
                );
            }
        }
    }
    tracing::info!(
        provider = "cp-023",
        namespaces = report.namespaces,
        events = report.events,
        committed = report.committed,
        conflicts = report.conflicts,
        deferred = report.deferred,
        reconciliations = report.reconciliations,
        feed_gaps = report.feed_gaps,
        held = report.held,
        closed = report.closed,
        close_deferred = report.close_deferred,
        "billing intake: tick"
    );
    report
}

fn merge(into: &mut TickReport, r: &TickReport) {
    into.held = into.held.saturating_add(r.held);
    into.events = into.events.saturating_add(r.events);
    into.committed = into.committed.saturating_add(r.committed);
    into.deferred = into.deferred.saturating_add(r.deferred);
    into.reconciliations = into.reconciliations.saturating_add(r.reconciliations);
    into.feed_gaps = into.feed_gaps.saturating_add(r.feed_gaps);
    into.stopped = into.stopped.saturating_add(r.stopped);
    into.duplicates = into.duplicates.saturating_add(r.duplicates);
    into.closed = into.closed.saturating_add(r.closed);
    into.close_deferred = into.close_deferred.saturating_add(r.close_deferred);
}

/// The tick body's lent GapRecordIds (kind 0x009B), in order; none for an empty or unreadable body.
fn lent_gap_ids(body: &[u8]) -> Vec<[u8; 16]> {
    lent_ids(body, <GapRecordKind as IdKind>::KIND_CODE)
}

/// The tick body's lent IDs of SEAM-02 kind `kind`, in order; none for an empty or unreadable body.
fn lent_ids(body: &[u8], kind: u16) -> Vec<[u8; 16]> {
    if body.is_empty() {
        return Vec::new();
    }
    let Ok(b) = serde_json::from_slice::<TickBody>(body) else {
        tracing::warn!(
            provider = "cp-023",
            kind,
            "billing intake: the tick body does not decode; no IDs of this kind are lent"
        );
        return Vec::new();
    };
    b.lent_ids
        .iter()
        .filter(|l| l.kind == kind)
        .flat_map(|l| l.ids.iter())
        .filter_map(|h| <[u8; 16]>::try_from(unhex(h)?).ok())
        .filter(|id| id.iter().any(|b| *b != 0))
        .collect()
}

/// The nested request of `op` inside the tick `request`: its request ID, principal and deadline, `chain`, `body`; no
/// field 3 (authority), 9 (idempotency) or 14 (principal state generation), as the agent's relay requires.
fn nested(
    request: &DispatchRequest,
    op: &str,
    chain: Vec<ScopeRef>,
    body: Vec<u8>,
) -> DispatchRequest {
    DispatchRequest {
        request_id: request.request_id.clone(),
        operation: op.to_owned(),
        target_chain: chain,
        principal: request.principal.clone(),
        body,
        deadline_unix_ms: request.deadline_unix_ms,
        ..DispatchRequest::default()
    }
}

/// A problem document's `detail_code`, or its `code`.
fn problem_code(r: &DispatchResponse) -> String {
    let p: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
    p.get("detail_code")
        .or_else(|| p.get("code"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown")
        .to_owned()
}

/// One nested call and its 200 answer.
pub(super) fn call<T: DeserializeOwned>(
    forward: &dyn MetadataForward,
    inner: &DispatchRequest,
) -> Result<T, Halt> {
    match forward.forward(inner) {
        Forwarded::Answered(r) if r.status == 200 => serde_json::from_slice(&r.body)
            .map_err(|_| Halt::Failed("an answer that does not decode")),
        Forwarded::Answered(r) => {
            let code = problem_code(&r);
            if code == "MD_CONFLICT" {
                Err(Halt::Conflict)
            } else if code == "MD_AMBIGUOUS_COMMIT" {
                Err(Halt::Unknown)
            } else {
                Err(Halt::Refused(code))
            }
        }
        Forwarded::NotSent => Err(Halt::Refused("not sent".to_owned())),
        Forwarded::Unknown => Err(Halt::Unknown),
    }
}

pub(super) fn to_json<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, Halt> {
    serde_json::to_vec(v).map_err(|_| Halt::Failed("a body that does not encode"))
}

fn id16(h: &str) -> Option<[u8; 16]> {
    <[u8; 16]>::try_from(unhex(h)?).ok()
}

/// A namespace's `(tenant_id, namespace_id)`.
type Pair = ([u8; 16], [u8; 16]);

/// Step 1: the namespaces of this tick, paged from the remembered cursor.
fn list(
    state: &mut Intake,
    request: &DispatchRequest,
    forward: &dyn MetadataForward,
) -> Result<Vec<Pair>, Halt> {
    let mut out = Vec::new();
    let mut after = state.after.take();
    loop {
        let want = MAX_NAMESPACES_PER_TICK.saturating_sub(out.len());
        let body = ConsumerNamespaces {
            consumer: CONSUMER.to_owned(),
            after: after.clone(),
            limit: u32::try_from(want).unwrap_or(1),
        };
        let a: NamespacesAnswer = call(
            forward,
            &nested(
                request,
                OPERATION_CONSUMER_NAMESPACES,
                Vec::new(),
                to_json(&body)?,
            ),
        )?;
        for p in &a.namespaces {
            let (Some(t), Some(n)) = (id16(&p.tenant_id), id16(&p.namespace_id)) else {
                return Err(Halt::Failed("a namespace pair that is not two IDs"));
            };
            out.push((t, n));
        }
        match a.next {
            None => {
                // the end: the next tick starts from the first page
                state.after = None;
                return Ok(out);
            }
            Some(next) if out.len() >= MAX_NAMESPACES_PER_TICK => {
                state.after = Some(next);
                return Ok(out);
            }
            Some(next) => after = Some(next),
        }
    }
}

/// One namespace's work in one tick.
pub(super) struct NamespaceRun<'a> {
    request: &'a DispatchRequest,
    forward: &'a dyn MetadataForward,
    tenant: [u8; 16],
    pub(super) namespace: [u8; 16],
    pub(super) interval: LedgerInterval,
    pub(super) report: TickReport,
    /// The read answered a production read time (present, not development): a development-clock closure then counts
    /// as Open (module docs).
    production: bool,
    /// (S4.20 P5a c3) Storage's trusted time of the outbox read, Unix ms (0: the read answered no qualified time), an
    /// intake-made reconciliation's `created_at_ms`.
    read_ms: i64,
    /// Held intervals (`interval_start_ms`) and the events held behind each, for one WARN each at the end.
    held: BTreeMap<u64, u64>,
}

impl<'a> NamespaceRun<'a> {
    /// (S4.20 P4b2) A NamespaceRun of one management ROUTE dispatch in `tenant`'s `namespace`, for the reconciliation
    /// accept's UsageCorrection inserts ([`Self::correction_inserts`], the one write path): it builds writes only; the
    /// route sends its own commit.
    pub(super) fn for_route(
        request: &'a DispatchRequest,
        forward: &'a dyn MetadataForward,
        tenant: [u8; 16],
        namespace: [u8; 16],
    ) -> Self {
        NamespaceRun {
            request,
            forward,
            tenant,
            namespace,
            interval: LedgerInterval::RELEASE,
            report: TickReport::default(),
            production: false,
            read_ms: 0,
            held: BTreeMap::new(),
        }
    }
}

/// One interval's `0x17` row as a point read answered it: its whole key and, if present, its body and revision.
pub(super) struct StatusRow {
    pub(super) key: Vec<u8>,
    pub(super) stored: Option<(IntervalStatus, u64)>,
}

/// A page's plan after the cut (module docs).
struct Cut {
    plan: Plan,
    /// Cut before a gap, or (S4.20 P5a c3) a reconcile body, past the lent IDs.
    deferred: bool,
    /// The closed intervals the cut holds, and how many events of the page it keeps in the outbox.
    held: Vec<u64>,
    held_events: u64,
    /// (S4.20 P2-5) The production-closed intervals whose evidence becomes UsageCorrections (module docs).
    corrected: BTreeSet<u64>,
}

pub(super) fn closed_state(s: &IntervalStatus) -> bool {
    matches!(
        s.state,
        interval_state::CLOSED | interval_state::CLOSED_WITH_GAPS
    )
}

/// (S4.20 P2-5) Whether a UsageCorrection may be written for the interval whose `0x17` row is `row` (`None`: absent):
/// only for a PRODUCTION closure, Closed or ClosedWithGaps and not labelled `development_clock`. Open, Closing, a
/// development-clock closure and an absent row (the namespace deleted, or never opened) are refused, never treated as
/// closed.
pub(super) fn correction_allowed(row: Option<&IntervalStatus>) -> bool {
    // SEAM-25 INV-BIL-32: (XO ruling of 19 Nov 2026: no records.commit assert) a production closure is monotonic: it is
    // never edited and never reopened (the only replace of a closed row is the development-clock re-close, of
    // development_clock rows only). So reading the row in this tick and then writing the 0x1B insert has no race: closed
    // once is closed forever, and anything not production-closed is refused here, so the check fails closed. The two
    // non-exceptions: restore/PITR (SEAM-24) does not touch the administrative 0x10-0x1F families today, so it cannot
    // roll a closed row back to Open; deletion removes the row, and an absent row is refused
    row.is_some_and(|s| closed_state(s) && !s.development_clock)
}

/// (S4.20 P5a, XO G1) The namespace's correction sequence (BillingSystem kind 1 `tenant ‖ "INV-UC" ‖ namespace`) as a
/// writer read it: its value, 0 when absent, and the row's revision (`None`: absent).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct SequenceRead {
    pub(super) value: u64,
    pub(super) revision: Option<u64>,
}

/// (S4.20 P5a) The value of a stored correction sequence counter `s` of `namespace` in `tenant`.
///
/// # Errors
/// A row of another kind or key (`SEAM-03 INV-MD-05`).
pub(super) fn sequence_of(
    s: &BillingSystem,
    tenant: &[u8; 16],
    namespace: &[u8; 16],
) -> Result<u64, &'static str> {
    // SEAM-03 INV-MD-05: the value names its key
    if s.kind != BILLING_SYSTEM_KIND_INVOICE_NUMBER
        || s.key != correction_sequence_key(tenant, namespace)
        || s.correction.is_some()
    {
        return Err("a correction sequence of another key");
    }
    Ok(s.last_number)
}

/// (S4.20 P5a) The entry of the stored index row `body` at `seq` of `namespace` in `tenant`.
///
/// # Errors
/// A body that does not decode, or of another kind, key or seq (`SEAM-03 INV-MD-05`).
pub(super) fn index_entry(
    body: &[u8],
    tenant: &[u8; 16],
    namespace: &[u8; 16],
    seq: u64,
) -> Result<CorrectionIndexEntry, &'static str> {
    let s = records::decode_billing_system(body).map_err(|_| "a correction index body")?;
    // SEAM-03 INV-MD-05: the value names its key
    if s.kind != BILLING_SYSTEM_KIND_CORRECTION_INDEX
        || s.key != correction_index_key(tenant, namespace, seq)
        || s.last_number != seq
    {
        return Err("a correction index row of another key");
    }
    s.correction
        .ok_or("a correction index row without its entry")
}

/// The stored cursors of a namespace and each one's revision.
#[derive(Default)]
pub(super) struct StoredCursors {
    pub(super) cursors: Cursors,
    revisions: BTreeMap<CursorKey, u64>,
    /// (S4.20 P2-4) The closer cursor and its revision, if stored.
    pub(super) closer: Option<(CloserCursor, u64)>,
}

/// One cursor's group of writes (module docs).
#[derive(Default)]
struct Group {
    writes: Vec<RecordWrite>,
    usage: BTreeMap<UsageKey, (Quantity, i64)>,
    ack: Option<ConsumerAck>,
    bytes: usize,
    /// (S4.20 P2-5) The intervals its UsageCorrection writes correct (re-checked at commit).
    corrected: BTreeSet<u64>,
    /// (S4.20 P5a) Its UsageCorrections: written at commit through [`NamespaceRun::correction_inserts`], with their index
    /// rows and the sequence move from the value that commit reads.
    corrections: Vec<UsageCorrection>,
    /// (S4.20 P5a c3) Its intake-made Reconciliation documents, each under its lent ReconciliationId: inserted at commit
    /// with the correction sequence that commit reads (`corrections_seq`).
    reconciliations: Vec<BillingDocument>,
}

/// (S4.20 P5a) What one UsageCorrection costs of [`COMMIT_BYTES`]: its own row and its index row, hex, with overhead.
const CORRECTION_WRITE_BYTES: usize = 2048;
/// (S4.20 P5a) What a commit's correction sequence move costs of [`COMMIT_BYTES`].
const SEQUENCE_WRITE_BYTES: usize = 512;

impl Group {
    fn push(&mut self, w: RecordWrite) {
        self.bytes = self
            .bytes
            .saturating_add(w.key.len())
            .saturating_add(w.value.len())
            .saturating_add(WRITE_OVERHEAD);
        self.writes.push(w);
    }

    /// (S4.20 P5a) Adds correction `c`, costed as its two rows.
    fn push_correction(&mut self, c: UsageCorrection) {
        self.bytes = self.bytes.saturating_add(CORRECTION_WRITE_BYTES);
        self.corrections.push(c);
    }

    /// (S4.20 P5a) The writes its corrections add at commit, exactly ([`NamespaceRun::commit`] checks it against the
    /// writer's rows): one per correction, (c4) an index row per level correction only, and the sequence move.
    fn correction_writes(&self) -> usize {
        match self.corrections.len() {
            0 => 0,
            n => {
                let levels = self
                    .corrections
                    .iter()
                    .filter(|c| c.level_delta != 0)
                    .count();
                n.saturating_add(levels).saturating_add(1)
            }
        }
    }

    /// (S4.20 P5a c3) Adds reconciliation `d`, costed as its one insert.
    fn push_reconciliation(&mut self, d: BillingDocument) {
        self.bytes = self.bytes.saturating_add(RECONCILIATION_WRITE_BYTES);
        self.reconciliations.push(d);
    }

    /// Whether it writes or acks nothing.
    fn is_empty(&self) -> bool {
        self.writes.is_empty()
            && self.ack.is_none()
            && self.corrections.is_empty()
            && self.reconciliations.is_empty()
    }
}

/// Adds `(q, l)` to `usage[key]`.
fn add_usage(
    usage: &mut BTreeMap<UsageKey, (Quantity, i64)>,
    key: UsageKey,
    q: Quantity,
    l: i64,
) -> Result<(), Halt> {
    let e = usage.entry(key).or_insert((Quantity(0), 0));
    e.0 =
        e.0.checked_add(q)
            .map_err(|_| Halt::Failed("an IntervalUsage sum leaves i128"))?;
    e.1 =
        e.1.checked_add(l)
            .ok_or(Halt::Failed("an IntervalUsage level sum leaves i64"))?;
    Ok(())
}

/// (S4.20 P2-5) Whether a batch row moves anything (a zero delta becomes no correction).
fn nonzero(r: &records::UsageRow) -> bool {
    r.level_delta != 0 || !matches!(Quantity::parse_canonical(&r.quantity), Ok(q) if q.0 == 0)
}

/// (S4.20 P2-5) The UsageCorrections `p` writes for the `corrected` intervals: one per batch row (a series of one
/// cursor's batch) that falls in one of them and moves anything; each takes one lent ID.
fn corrections_needed(p: &Plan, corrected: &BTreeSet<u64>) -> usize {
    p.batches
        .iter()
        .flat_map(|(_, b)| b.rows.iter())
        .filter(|r| corrected.contains(&r.interval_start_ms) && nonzero(r) && !level_component(r))
        .count()
}

/// (S4.20 P2-5 review) Whether batch row `r` carries a level component: any nonzero `level_delta`, or a row that moves
/// anything of a level meter (`TimeIntegralOfLevel`, the closer's `level_meters` predicate; an ordinal outside the
/// catalogue counts as one, failing closed).
fn level_component(r: &records::UsageRow) -> bool {
    r.level_delta != 0
        || (nonzero(r)
            && u16::try_from(r.meter_ordinal)
                .ok()
                .and_then(|o| by_ordinal(MeterOrdinal(o)))
                .is_none_or(|m| m.aggregation == Aggregation::TimeIntegralOfLevel))
}

/// (S4.20 P2-5 review) The `corrected` (production-closed) intervals that `p` carries a level component for: held, never
/// corrected (module docs).
fn level_late(p: &Plan, corrected: &BTreeSet<u64>) -> BTreeSet<u64> {
    p.batches
        .iter()
        .flat_map(|(_, b)| b.rows.iter())
        .filter(|r| corrected.contains(&r.interval_start_ms) && level_component(r))
        .map(|r| r.interval_start_ms)
        .collect()
}

impl NamespaceRun<'_> {
    fn chain(&self) -> Vec<ScopeRef> {
        vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: self.tenant.to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: self.namespace.to_vec(),
            },
        ]
    }

    pub(super) fn call<T: DeserializeOwned>(&self, op: &str, body: Vec<u8>) -> Result<T, Halt> {
        call(self.forward, &nested(self.request, op, self.chain(), body))
    }

    /// The administrative scope `family`'s keys sit under: the system's for BillingSystem (S4.20 P5a: the correction
    /// sequence and its index), the namespace's tenant's for every other.
    fn scope_of(&self, family: u8) -> AdminScope {
        if family == FAMILY_SYSTEM {
            AdminScope::System
        } else {
            AdminScope::Tenant(self.tenant)
        }
    }

    /// `header ‖ family` of `family` under the namespace's tenant (or, for BillingSystem, the system).
    pub(super) fn header(&self, family: u8) -> Result<Vec<u8>, Halt> {
        Ok(KeyBuf::administrative(self.scope_of(family), family)
            .map_err(|_| Halt::Failed("a key header"))?
            .as_bytes()
            .to_vec())
    }

    pub(super) fn key(
        &self,
        family: u8,
        build: impl FnOnce(&mut KeyBuf) -> Result<(), Halt>,
    ) -> Result<Vec<u8>, Halt> {
        let mut k = KeyBuf::administrative(self.scope_of(family), family)
            .map_err(|_| Halt::Failed("a key header"))?;
        build(&mut k)?;
        k.finish().map_err(|_| Halt::Failed("a key"))
    }

    pub(super) fn cursor_key(&self, c: &CursorKey) -> Result<Vec<u8>, Halt> {
        let ns = self.namespace;
        self.key(FAMILY_CURSOR, |k| {
            k.id(&ns)
                .map_err(|_| Halt::Failed("a namespace ID"))?
                .u8(c.kind())
                .esc(&c.key_bytes());
            Ok(())
        })
    }

    fn batch_key(&self, c: &CursorKey, to: u64) -> Result<Vec<u8>, Halt> {
        let ns = self.namespace;
        self.key(FAMILY_BATCH, |k| {
            k.id(&ns)
                .map_err(|_| Halt::Failed("a namespace ID"))?
                .u8(c.kind())
                .esc(&c.key_bytes())
                .u64(to);
            Ok(())
        })
    }

    fn usage_key(&self, u: &UsageKey) -> Result<Vec<u8>, Halt> {
        let ns = self.namespace;
        let (kind, principal) = u
            .principal_fields()
            .map_err(|_| Halt::Failed("a usage principal"))?;
        let kind = u8::try_from(kind).map_err(|_| Halt::Failed("a usage principal kind"))?;
        self.key(FAMILY_USAGE, |k| {
            k.u64(u.interval_start_ms).u16(u.meter.0);
            let bad = |_| Halt::Failed("a usage key ID");
            k.id(&ns)
                .map_err(bad)?
                .id_or_zero(u.bucket.as_ref().map(|b| b.as_bytes()))
                .map_err(bad)?
                .u8(kind)
                .id_or_zero(principal.as_ref().map(|p| p.as_bytes()))
                .map_err(bad)?;
            Ok(())
        })
    }

    pub(super) fn status_key(&self, interval_start_ms: u64) -> Result<Vec<u8>, Halt> {
        let ns = self.namespace;
        self.key(FAMILY_STATUS, |k| {
            k.id(&ns)
                .map_err(|_| Halt::Failed("a namespace ID"))?
                .u64(interval_start_ms);
            Ok(())
        })
    }

    pub(super) fn gap_key(&self, id: &[u8; 16]) -> Result<Vec<u8>, Halt> {
        let ns = self.namespace;
        self.key(FAMILY_GAP, |k| {
            let bad = |_| Halt::Failed("a gap key ID");
            k.id(&ns).map_err(bad)?.id(id).map_err(bad)?;
            Ok(())
        })
    }

    /// (S4.20 P2-5) The ADMINISTRATIVE `0x1B` key `namespace_id ‖ interval_start_ms ‖ correction_id`.
    fn correction_key(&self, interval_start_ms: u64, id: &[u8; 16]) -> Result<Vec<u8>, Halt> {
        let ns = self.namespace;
        self.key(FAMILY_CORRECTION, |k| {
            let bad = |_| Halt::Failed("a correction key ID");
            k.id(&ns).map_err(bad)?.u64(interval_start_ms);
            k.id(id).map_err(bad)?;
            Ok(())
        })
    }

    /// (S4.20 P2-5) The UsageCorrection the intake appends for `row`'s delta under the lent `id`, linked to the closed
    /// interval `row` falls in, with the position of `batch` (the cursor `source`) read from outbox partition `part`.
    fn intake_correction(
        &self,
        id: [u8; 16],
        row: &records::UsageRow,
        source: &CursorKey,
        batch: &UsageBatch,
        part: u16,
    ) -> Result<UsageCorrection, Halt> {
        let (source_cursor_kind, producer_id, boot_epoch) = match source {
            CursorKey::Partition(_) => (CURSOR_KIND_PARTITION, Vec::new(), 0),
            CursorKey::Producer {
                producer,
                boot_epoch,
            } => (
                CURSOR_KIND_PRODUCER,
                producer.as_bytes().to_vec(),
                *boot_epoch,
            ),
            CursorKey::Closer => return Err(Halt::Failed("a closer cursor in an intake plan")),
        };
        Ok(UsageCorrection {
            namespace_id: self.namespace.to_vec(),
            interval_start_ms: row.interval_start_ms,
            correction_id: id.to_vec(),
            meter_ordinal: row.meter_ordinal,
            bucket_id: row.bucket_id.clone(),
            principal_kind: row.principal_kind,
            principal_id: row.principal_id.clone(),
            quantity: row.quantity.clone(),
            level_delta: row.level_delta,
            source_cursor_kind,
            producer_id,
            boot_epoch,
            seq: batch.to_position,
            partition: u32::from(part),
            development_interval: self.interval == LedgerInterval::DEVELOPMENT,
            reconciliation_id: Vec::new(),
        })
    }

    /// (S4.20 P4b2) THE 0x1B write path of CP-023, shared by the intake's late evidence and the reconciliation accept
    /// route: one insert per correction of `corrections`, each of this namespace, under its own lent ID and key.
    /// (S4.20 P5a, XO G1/G2) With them, in the same commit: the i-th correction is the sequence's `seq.value + i` (`seq`
    /// the namespace's correction sequence as the caller read it), (c4, review MED-1) and a level correction (nonzero
    /// `level_delta`) has one insert-only index row at that seq, a counter-only one none; and the sequence's move to
    /// `seq.value + n` (an insert at n when absent, else a compare-and-set at the revision read). A commit of
    /// corrections never travels without the move, so two writers racing on one namespace's corrections serialize on
    /// its counter.
    pub(super) fn correction_inserts(
        &self,
        corrections: &[UsageCorrection],
        seq: SequenceRead,
    ) -> Result<Vec<RecordWrite>, Halt> {
        let mut out = Vec::with_capacity(corrections.len().saturating_mul(2).saturating_add(1));
        let mut at = seq.value;
        for c in corrections {
            out.push(self.correction_write(c)?);
            at = at
                .checked_add(1)
                .ok_or(Halt::Failed("a correction sequence past u64"))?;
            // SEAM-25 INV-BIL-32: (S4.20 P5a c4, review MED-1) the index holds level corrections only, so a closer's or
            // a reconciliation's unfolded bound never counts the tick's counter-only corrections
            if c.level_delta != 0 {
                out.push(self.index_write(at, c)?);
            }
        }
        if !corrections.is_empty() {
            out.push(self.sequence_write(at, seq.revision)?);
        }
        Ok(out)
    }

    /// (S4.20 P5a) The whole BillingSystem key of `kind ‖ esc(body_key)` (system scope).
    fn system_key(&self, kind: u32, body_key: &[u8]) -> Result<Vec<u8>, Halt> {
        let kind = u8::try_from(kind).map_err(|_| Halt::Failed("a BillingSystem kind"))?;
        self.key(FAMILY_SYSTEM, |k| {
            k.u8(kind).esc(body_key);
            Ok(())
        })
    }

    /// (S4.20 P5a) The namespace's correction sequence counter's whole key (kind 1, `tenant ‖ "INV-UC" ‖ namespace`).
    pub(super) fn sequence_key(&self) -> Result<Vec<u8>, Halt> {
        self.system_key(
            BILLING_SYSTEM_KIND_INVOICE_NUMBER,
            &correction_sequence_key(&self.tenant, &self.namespace),
        )
    }

    /// (S4.20 P5a) The `seq`-th correction's index row's whole key (kind 2, `tenant ‖ namespace ‖ seq`).
    pub(super) fn index_key(&self, seq: u64) -> Result<Vec<u8>, Halt> {
        self.system_key(
            BILLING_SYSTEM_KIND_CORRECTION_INDEX,
            &correction_index_key(&self.tenant, &self.namespace, seq),
        )
    }

    /// (S4.20 P5a) The insert of correction `c`'s index row at `seq`.
    fn index_write(&self, seq: u64, c: &UsageCorrection) -> Result<RecordWrite, Halt> {
        let body = records::encode_billing_system(&BillingSystem {
            kind: BILLING_SYSTEM_KIND_CORRECTION_INDEX,
            key: correction_index_key(&self.tenant, &self.namespace, seq),
            last_number: seq,
            tenant_id: self.tenant.to_vec(),
            correction: Some(CorrectionIndexEntry::of(c)),
        })
        .map_err(|_| Halt::Failed("a correction index body"))?;
        // SEAM-25 INV-BIL-32: (XO G2) an index row is inserted once, never replaced
        Self::write(
            &self.index_key(seq)?,
            BILLING_SYSTEM_SCHEMA_ID,
            &body,
            WriteKind::Insert,
            None,
        )
    }

    /// (S4.20 P5a) The sequence counter's move to `to`: an insert when it was absent, else a compare-and-set at
    /// `revision`.
    fn sequence_write(&self, to: u64, revision: Option<u64>) -> Result<RecordWrite, Halt> {
        let body = records::encode_billing_system(&BillingSystem {
            kind: BILLING_SYSTEM_KIND_INVOICE_NUMBER,
            key: correction_sequence_key(&self.tenant, &self.namespace),
            last_number: to,
            tenant_id: self.tenant.to_vec(),
            correction: None,
        })
        .map_err(|_| Halt::Failed("a correction sequence body"))?;
        // SEAM-25 INV-BIL-12: (XO G1) the counter moves only by compare-and-set from the value read
        Self::cas(
            &self.sequence_key()?,
            BILLING_SYSTEM_SCHEMA_ID,
            &body,
            revision,
        )
    }

    /// (S4.20 P5a) The namespace's correction sequence as stored now: its value (0 when absent) and revision.
    pub(super) fn read_sequence(&self) -> Result<SequenceRead, Halt> {
        let key = self.sequence_key()?;
        let row = self
            .point_read(FAMILY_SYSTEM, std::slice::from_ref(&key))?
            .pop()
            .ok_or(Halt::Failed("a named key unanswered"))?;
        if row.absent {
            return Ok(SequenceRead::default());
        }
        let body = unhex(&row.value).ok_or(Halt::Failed("a sequence value that is not hex"))?;
        let s = records::decode_billing_system(&body)
            .map_err(|_| Halt::Failed("a correction sequence body"))?;
        sequence_of(&s, &self.tenant, &self.namespace)
            .map(|value| SequenceRead {
                value,
                revision: Some(row.revision),
            })
            .map_err(Halt::Failed)
    }

    /// (S4.20 P5a; c4, review MED-1) The index entries of seqs `(after, through]` in seq order, scanned under the
    /// namespace's index prefix past `after`'s key in pages of [`MAX_RECORDS_READ`]: the index is sparse (a row per
    /// level correction only), so this reads only the rows that exist. `None` when more than `cap` lie there, never a
    /// part of them. A row past `through` was written after the caller's sequence read: the scan stops at it.
    pub(super) fn read_index(
        &self,
        after: u64,
        through: u64,
        cap: u64,
    ) -> Result<Option<Vec<(u64, CorrectionIndexEntry)>>, Halt> {
        let hl = self.header(FAMILY_SYSTEM)?.len();
        let suffix = |seq: u64| -> Result<Vec<u8>, Halt> {
            Ok(self.index_key(seq)?.get(hl..).unwrap_or_default().to_vec())
        };
        let prefix = correction_index_prefix(&self.tenant, &self.namespace);
        let mut cursor = if after == 0 {
            None
        } else {
            Some(hex(&suffix(after)?))
        };
        let mut out: Vec<(u64, CorrectionIndexEntry)> = Vec::new();
        // each full page brings MAX_RECORDS_READ rows, so cap / MAX_RECORDS_READ + 2 pages pass the cap or the end
        let pages = cap
            .checked_div(u64::from(MAX_RECORDS_READ))
            .unwrap_or(0)
            .saturating_add(2);
        for _ in 0..pages {
            let body = RecordsRead {
                family: FAMILY_SYSTEM,
                namespace_id: hex(&self.namespace),
                keys: None,
                prefix: Some(hex(&prefix)),
                after: cursor.take(),
                limit: MAX_RECORDS_READ,
            };
            let a: RecordsReadAnswer = self.call(OPERATION_RECORDS_READ, to_json(&body)?)?;
            for row in &a.rows {
                let body =
                    unhex(&row.value).ok_or(Halt::Failed("an index value that is not hex"))?;
                let s = records::decode_billing_system(&body)
                    .map_err(|_| Halt::Failed("a correction index body"))?
                    .last_number;
                // SEAM-03 INV-MD-05: the value names its key, and the scan answers in key (= seq) order past `after`
                if unhex(&row.key) != Some(suffix(s)?) || out.last().map_or(after, |l| l.0) >= s {
                    return Err(Halt::Failed("a correction index row out of its place"));
                }
                if s > through {
                    return Ok(Some(out));
                }
                if u64::try_from(out.len()).unwrap_or(u64::MAX) >= cap {
                    return Ok(None);
                }
                let e =
                    index_entry(&body, &self.tenant, &self.namespace, s).map_err(Halt::Failed)?;
                out.push((s, e));
            }
            match a.next {
                Some(n) => cursor = Some(n),
                None => return Ok(Some(out)),
            }
        }
        Ok(None)
    }

    /// (S4.20 P2-5) The one write of a UsageCorrection (the only 0x1B write path of CP-023): an insert of `c` under its
    /// own key (`c`'s namespace this run's, its interval and its lent correction ID).
    fn correction_write(&self, c: &UsageCorrection) -> Result<RecordWrite, Halt> {
        // SEAM-03 INV-MD-05: the body names this run's namespace (its key's)
        if c.namespace_id.as_slice() != self.namespace.as_slice() {
            return Err(Halt::Failed("a correction of another namespace"));
        }
        let id = <[u8; 16]>::try_from(c.correction_id.as_slice())
            .map_err(|_| Halt::Failed("a correction ID"))?;
        let body = records::encode_usage_correction(c)
            .map_err(|_| Halt::Failed("a UsageCorrection body"))?;
        // SEAM-25 INV-BIL-32: (nv-stx5's Q4 (1)) insert only: a correction is appended, never replaced
        Self::write(
            &self.correction_key(c.interval_start_ms, &id)?,
            USAGE_CORRECTION_SCHEMA_ID,
            &body,
            WriteKind::Insert,
            None,
        )
    }

    /// The whole SEAM-03 value of `body` under `key`, owned as the key's (the tenant, no namespace; (S4.20 P5a) a
    /// system key's BillingSystem row: nobody, as the invoice routes' `write`).
    pub(super) fn write(
        key: &[u8],
        schema_id: u16,
        body: &[u8],
        kind: WriteKind,
        revision: Option<u64>,
    ) -> Result<RecordWrite, Halt> {
        let (h, _) = validate_key(key).map_err(|_| Halt::Failed("a key the registry refuses"))?;
        let tenant = match h.admin_scope {
            Some(AdminScope::System) => [0; 16],
            _ => h.tenant.ok_or(Halt::Failed("a key without its tenant"))?,
        };
        let value = encode_value(
            &h,
            &ValueHeader {
                domain: h.domain,
                family: h.record_family,
                protection: ValueProtection::None,
                schema_id,
                schema_version: 1,
                flags: 0,
                owner_tenant: tenant,
                owner_namespace: [0; 16],
                record_revision: 1,
                required_caps: Vec::new(),
                ext: Vec::new(),
            },
            body,
        )
        .map_err(|_| Halt::Failed("a value that does not encode"))?;
        Ok(RecordWrite {
            family: h.family,
            key: hex(key),
            value: hex(&value),
            kind,
            expected_revision: revision,
        })
    }

    /// Replace at `revision`, or insert if absent.
    pub(super) fn cas(
        key: &[u8],
        schema_id: u16,
        body: &[u8],
        revision: Option<u64>,
    ) -> Result<RecordWrite, Halt> {
        match revision {
            Some(r) => Self::write(key, schema_id, body, WriteKind::Replace, Some(r)),
            None => Self::write(key, schema_id, body, WriteKind::Insert, None),
        }
    }

    fn run(&mut self, lent: &mut LentPools) -> Result<(), Halt> {
        let stored = self.read_cursors()?;
        let read = ConsumerRead {
            consumer: CONSUMER.to_owned(),
            classes: vec![CLASS.to_owned()],
            limit: MAX_READ_EVENTS,
            max_bytes: READ_BYTES,
            start_partition: 0,
        };
        let answer: ConsumerReadAnswer = self.call(OPERATION_CONSUMER_READ, to_json(&read)?)?;
        // SEAM-25 INV-BIL-32: (nv-stx5's Q1 (b) ruling) only the development flag of a present read time is used here, to tell a
        // production re-entry; an absent one (time not qualified) is not production, so a development-clock closure
        // still holds. The closer (P2-4) decodes the whole read time through SEAM-06's ReadTime::from_wire
        self.production = answer.read_time.as_ref().is_some_and(|t| !t.development);
        // (S4.20 P5a c3) an intake-made reconciliation's created_at_ms: the read's trusted time, decoded only through
        // the ReadTime::from_wire of SEAM-06; 0 when storage answered no qualified time (the document still records
        // its source's effective_ms), so an unqualified clock never holds a reconcile body
        self.read_ms = super::document_route::read_ms(answer.read_time.as_ref()).unwrap_or(0);
        for page in &answer.partitions {
            self.partition(page, &stored, lent)?;
        }
        // SEAM-25 INV-BIL-33: (S4.20 P2-4) the closer runs only on a read that covered every partition and applied all
        // of it: nothing past a bound, no feed gap, no stopped cursor, no deferral and no held event
        let covered = answer.next_partition.is_none()
            && answer.partitions.iter().all(|p| !p.more && !p.feed_gap)
            && self.report.stopped == 0
            && self.report.deferred == 0
            && self.report.held == 0
            && self.report.feed_gaps == 0;
        super::closer::run(self, covered, answer.read_time.as_ref(), &mut lent.gaps)
    }

    /// Every cursor row of the namespace, with its revision.
    pub(super) fn read_cursors(&self) -> Result<StoredCursors, Halt> {
        let header = self.header(FAMILY_CURSOR)?;
        let mut out = StoredCursors::default();
        let mut after = None;
        for _ in 0..MAX_CURSOR_PAGES {
            let body = RecordsRead {
                family: FAMILY_CURSOR,
                namespace_id: hex(&self.namespace),
                keys: None,
                prefix: Some(hex(&self.namespace)),
                after: after.take(),
                limit: CURSOR_PAGE,
            };
            let a: RecordsReadAnswer = self.call(OPERATION_RECORDS_READ, to_json(&body)?)?;
            for row in &a.rows {
                self.cursor_row(&header, row, &mut out)?;
            }
            match a.next {
                Some(n) => after = Some(n),
                None => return Ok(out),
            }
        }
        Err(Halt::Failed("more cursor rows than one tick reads"))
    }

    fn cursor_row(
        &self,
        header: &[u8],
        row: &RecordRow,
        out: &mut StoredCursors,
    ) -> Result<(), Halt> {
        // SEAM-25 INV-BIL-03: a cursor row intake cannot read stops the namespace; it is never skipped
        let bad = Halt::Failed("a cursor row that does not decode");
        let mut full = header.to_vec();
        full.extend_from_slice(
            &unhex(&row.key).ok_or(Halt::Failed("a cursor key that is not hex"))?,
        );
        let (_, mut r) = read_header(&full).map_err(|_| Halt::Failed("a cursor key"))?;
        if r.id().ok() != Some(self.namespace) {
            return Err(Halt::Failed("a cursor row of another namespace"));
        }
        let kind = r.byte().map_err(|_| Halt::Failed("a cursor key"))?;
        let ck = r.esc().map_err(|_| Halt::Failed("a cursor key"))?;
        r.finish().map_err(|_| Halt::Failed("a cursor key"))?;
        let key = CursorKey::from_parts(kind, &ck).map_err(|_| Halt::Failed("a cursor key"))?;
        let body = unhex(&row.value).ok_or(Halt::Failed("a cursor value that is not hex"))?;
        let c = records::decode_intake_cursor(&body).map_err(|_| Halt::Failed("a cursor body"))?;
        match key {
            CursorKey::Partition(p) => {
                if c.cursor_kind != CURSOR_KIND_PARTITION {
                    return Err(bad);
                }
                out.cursors.partitions.insert(p, c.last_applied_order);
            }
            CursorKey::Producer {
                producer,
                boot_epoch,
            } => {
                let cc =
                    CheckpointCursor::from_record(producer, boot_epoch, &c).map_err(|_| bad)?;
                out.cursors.producers.insert((producer, boot_epoch), cc);
            }
            CursorKey::Closer => {
                // SEAM-25 INV-BIL-03: (S4.20 P2-3) the closer's own cursor is no intake position: checked, then
                // kept for the closer (P2-4) only, never a halt and never a partition or producer cursor
                let cc = CloserCursor::from_record(&c).map_err(|_| bad)?;
                out.closer = Some((cc, row.revision));
                return Ok(());
            }
        }
        out.revisions.insert(key, row.revision);
        Ok(())
    }

    /// One partition page: its plan and the plan's commits.
    fn partition(
        &mut self,
        page: &PartitionPage,
        stored: &StoredCursors,
        lent: &mut LentPools,
    ) -> Result<(), Halt> {
        let part = page.partition;
        if page.feed_gap {
            // SEAM-25 INV-BIL-04: defensive only (S4.20 review H1): storage resumes this consumer at its first retained
            // event instead of answering feed_gap, because the trim never deletes its unacked class. Should one arrive,
            // it names no resume point, so no cursor can move past it with its GapRecord in the same commit: it stays
            // open and visible, one WARN per partition per tick, and the tick goes on with the other partitions
            // (nothing loops on it within a tick, and the next tick reads it afresh)
            self.report.feed_gaps = self.report.feed_gaps.saturating_add(1);
            tracing::warn!(
                provider = "cp-023",
                namespace = %hex(&self.namespace),
                partition = part,
                acked_order = page.acked_order,
                "billing intake: the outbox trimmed unacknowledged evidence (MD_FEED_GAP); the partition is left open"
            );
            return Ok(());
        }
        let cur = stored.cursors.partitions.get(&part).copied().unwrap_or(0);
        if page.events.is_empty() && page.through <= cur {
            return Ok(());
        }
        let mut events = Vec::with_capacity(page.events.len());
        for e in &page.events {
            if e.class != CLASS {
                return Err(Halt::Failed("an event of another class"));
            }
            let payload = unhex(&e.data).ok_or(Halt::Failed("an event payload that is not hex"))?;
            events.push(OutboxEvent {
                partition: part,
                commit_order: e.commit_order,
                payload,
            });
        }
        self.report.events = self
            .report
            .events
            .saturating_add(u64::try_from(events.len()).unwrap_or(u64::MAX));
        let cut = self.plan(part, page.through, &events, &stored.cursors, lent.avail())?;
        if cut.deferred {
            self.report.deferred = self.report.deferred.saturating_add(1);
        }
        if !cut.held.is_empty() {
            self.report.held = self.report.held.saturating_add(cut.held_events);
            for i in &cut.held {
                let n = self.held.entry(*i).or_insert(0);
                *n = n.saturating_add(cut.held_events);
            }
        }
        let (plan, corrected) = (cut.plan, cut.corrected);
        self.report.duplicates = self.report.duplicates.saturating_add(plan.duplicates);
        for s in &plan.stopped {
            self.report.stopped = self.report.stopped.saturating_add(1);
            // SEAM-25 INV-BIL-03: a stopped cursor does not advance past the event until an operator acts
            tracing::warn!(
                provider = "cp-023",
                namespace = %hex(&self.namespace),
                partition = part,
                at = s.at,
                code = s.code,
                why = s.why,
                "billing intake: a cursor stopped"
            );
        }
        if plan.partitions.is_empty() && plan.producers.is_empty() {
            return Ok(());
        }
        self.commit_plan(part, &plan, stored, lent, &corrected)
    }

    /// The plan of one partition's `events` up to `through`, cut before the first event whose plan needs more gap,
    /// correction or (S4.20 P5a c3) reconciliation IDs than `(avail, avail_corr, avail_rec)`, or a held closed interval
    /// (module docs).
    fn plan(
        &self,
        part: u16,
        through: u64,
        events: &[OutboxEvent],
        cursors: &Cursors,
        (avail, avail_corr, avail_rec): (usize, usize, usize),
    ) -> Result<Cut, Halt> {
        let cur = cursors.partitions.get(&part).copied().unwrap_or(0);
        let batch_of = |k: usize| -> Batch {
            let reached = match events.get(k) {
                // cut before event k: the frontier stops just below it
                Some(e) => e.commit_order.saturating_sub(1).max(cur),
                None => through,
            };
            Batch {
                reached: [(part, reached)].into_iter().collect(),
                events: events.get(..k).unwrap_or_default().to_vec(),
            }
        };
        let full = plan_batch(&batch_of(events.len()), cursors, self.interval);
        // SEAM-25 INV-BIL-32: never applied to a closed row. (S4.20 P2-5, §3.12.3) Evidence of a PRODUCTION-closed
        // interval becomes UsageCorrections, one per series under a lent ID; a development-clock closure off production
        // time is held at its cursor as before (XO Q10 condition 1): the page is cut before it and the outbox keeps it
        let status = self.read_status(&full.intervals.keys().copied().collect())?;
        let corrected: BTreeSet<u64> = status
            .iter()
            .filter(|(_, r)| correction_allowed(r.stored.as_ref().map(|(s, _)| s)))
            .map(|(i, _)| *i)
            .collect();
        let closed: BTreeSet<u64> = status
            .iter()
            .filter(|(i, r)| {
                !corrected.contains(i) && r.stored.as_ref().is_some_and(|(s, _)| self.holds(s))
            })
            .map(|(i, _)| *i)
            .collect();
        // SEAM-25 INV-BIL-32: (§3.12.3) late level-meter evidence for a production-closed interval also moves every later closed
        // interval (δ × LEDGER_INTERVAL_MS each) and the open interval's opening level, which a correction of the closed
        // interval alone would lose. It stays held (the page cut before its whole event, the cursor and the ack below
        // it, one WARN per interval) until the carry propagation lands (P3); counter-only evidence is corrected
        // SEAM-02 INV-DM-24: (S4.20 P5a c3) each reconcile body takes one lent ReconciliationId; past them the page is cut
        // before the body, as for a gap past the lent IDs
        let fits = |p: &Plan| {
            p.gaps.len() <= avail
                && p.reconciliations.len() <= avail_rec
                && p.intervals.keys().all(|i| !closed.contains(i))
                && level_late(p, &corrected).is_empty()
                && corrections_needed(p, &corrected) <= avail_corr
        };
        if fits(&full) {
            return Ok(Cut {
                plan: full,
                deferred: false,
                held: Vec::new(),
                held_events: 0,
                corrected,
            });
        }
        // SEAM-02 INV-DM-24: (S4.20 P2-5) a correction with no lent ID left holds its interval until the next tick's
        // batch, as a hold (one WARN per interval), never a derived ID
        let short = corrections_needed(&full, &corrected) > avail_corr;
        let deferred = full.gaps.len() > avail || full.reconciliations.len() > avail_rec;
        if full.reconciliations.len() > avail_rec {
            // SEAM-02 INV-DM-24: (S4.20 P5a c3; XO ruling 24 Nov (0x009A tick lend, ≤4)) at most 4 reconcile bodies per
            // tick: the rest defer to the next tick's batch, one INFO per partition, and the partition never stalls
            tracing::info!(
                provider = "cp-023",
                namespace = %hex(&self.namespace),
                partition = part,
                reconciliations = full.reconciliations.len(),
                lent = avail_rec,
                "billing intake: a reconcile body past the lent ReconciliationIds defers to the next tick"
            );
        }
        if full.gaps.len() > avail {
            // SEAM-02 INV-DM-24: (nv-stx's SEAM-02 YES) a gap with no lent ID left defers to the next tick's batch
            tracing::info!(
                provider = "cp-023",
                namespace = %hex(&self.namespace),
                partition = part,
                gaps = full.gaps.len(),
                lent = avail,
                "billing intake: a gap past the lent IDs defers to the next tick"
            );
        }
        // the largest prefix that fits (a longer prefix never needs fewer gap IDs)
        let (mut lo, mut hi) = (0usize, events.len());
        while hi.saturating_sub(lo) > 1 {
            let mid = lo + (hi - lo) / 2;
            if fits(&plan_batch(&batch_of(mid), cursors, self.interval)) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let mut p = plan_batch(&batch_of(lo), cursors, self.interval);
        if !fits(&p) {
            (p, lo) = (Plan::default(), 0);
        }
        let levels = level_late(&full, &corrected);
        let held: Vec<u64> = full
            .intervals
            .keys()
            .filter(|i| {
                closed.contains(i) || levels.contains(i) || (short && corrected.contains(i))
            })
            .copied()
            .collect();
        let held_events = if held.is_empty() {
            0
        } else {
            u64::try_from(events.len().saturating_sub(lo)).unwrap_or(u64::MAX)
        };
        Ok(Cut {
            plan: p,
            deferred,
            held,
            held_events,
            corrected,
        })
    }

    /// The `0x17` rows of `starts`, read by key (module docs).
    pub(super) fn read_status(
        &self,
        starts: &BTreeSet<u64>,
    ) -> Result<BTreeMap<u64, StatusRow>, Halt> {
        let keys: Vec<Vec<u8>> = starts
            .iter()
            .map(|s| self.status_key(*s))
            .collect::<Result<_, Halt>>()?;
        let rows = self.point_read(FAMILY_STATUS, &keys)?;
        let mut out = BTreeMap::new();
        for ((start, key), row) in starts.iter().zip(keys).zip(rows) {
            let stored = if row.absent {
                None
            } else {
                let body = unhex(&row.value)
                    .ok_or(Halt::Failed("an IntervalStatus value that is not hex"))?;
                let s = records::decode_interval_status(&body)
                    .map_err(|_| Halt::Failed("an IntervalStatus body"))?;
                // SEAM-03 INV-MD-05: (nv-stx5's Q2) the value names its key's namespace
                if s.namespace_id != self.namespace {
                    return Err(Halt::Failed("an IntervalStatus of another namespace"));
                }
                Some((s, row.revision))
            };
            out.insert(*start, StatusRow { key, stored });
        }
        Ok(out)
    }

    /// A Closed or ClosedWithGaps row holds intake's evidence, except a development-clock closure on production time.
    fn holds(&self, s: &IntervalStatus) -> bool {
        // SEAM-25 INV-BIL-32: (nv-stx5's Q1 (b), nv-stx8's Q5 (c)) a development-clock closure read on production time is
        // discarded at production re-entry: intake treats it as Open and does not rewrite it; the closer re-closes it
        // (P2-4)
        closed_state(s) && !(s.development_clock && self.production)
    }

    /// The write of one interval's `0x17` row in a commit that applies its evidence (module docs); `None` for a
    /// development-clock closure on production time.
    fn status_write(
        &self,
        row: &StatusRow,
        unqualified: bool,
    ) -> Result<Option<RecordWrite>, Halt> {
        let (body, kind, revision) = match &row.stored {
            None => (
                // SEAM-25 INV-BIL-33: the first evidence of an interval opens its row, in the commit that applies it
                IntervalStatus {
                    state: interval_state::OPEN,
                    evidence_unqualified: unqualified,
                    development_interval: self.interval == LedgerInterval::DEVELOPMENT,
                    namespace_id: self.namespace.to_vec(),
                    ..IntervalStatus::default()
                },
                WriteKind::Insert,
                None,
            ),
            // SEAM-25 INV-BIL-32: closed since the plan's read: the closer won; nothing of this commit applies
            Some((s, _)) if self.holds(s) => return Err(Halt::Conflict),
            Some((s, _)) if closed_state(s) => return Ok(None),
            Some((s, rev)) => {
                let mut s = s.clone();
                // SEAM-25 INV-BIL-33: evidence_unqualified turns true and never back; an unchanged row is still
                // replaced at its revision, the guard a concurrent close loses or wins against
                s.evidence_unqualified |= unqualified;
                (s, WriteKind::Replace, Some(*rev))
            }
        };
        let body = records::encode_interval_status(&body)
            .map_err(|_| Halt::Failed("an IntervalStatus body"))?;
        Ok(Some(Self::write(
            &row.key,
            INTERVAL_STATUS_SCHEMA_ID,
            &body,
            kind,
            revision,
        )?))
    }

    /// `keys` (whole keys of `family`) read by key, in chunks: one row per key, in order.
    pub(super) fn point_read(&self, family: u8, keys: &[Vec<u8>]) -> Result<Vec<RecordRow>, Halt> {
        let hl = self.header(family)?.len();
        let mut out = Vec::with_capacity(keys.len());
        for chunk in keys.chunks(USAGE_KEYS_PER_READ) {
            let suffixes: Vec<String> = chunk
                .iter()
                .map(|k| hex(k.get(hl..).unwrap_or_default()))
                .collect();
            let body = RecordsRead {
                family,
                namespace_id: hex(&self.namespace),
                keys: Some(suffixes.clone()),
                prefix: None,
                after: None,
                limit: u32::try_from(chunk.len()).unwrap_or(1),
            };
            let a: RecordsReadAnswer = self.call(OPERATION_RECORDS_READ, to_json(&body)?)?;
            if a.next.is_some() {
                return Err(Halt::Failed("a point read cut short"));
            }
            let mut rows: BTreeMap<String, RecordRow> =
                a.rows.into_iter().map(|r| (r.key.clone(), r)).collect();
            for s in &suffixes {
                // SEAM-03 INV-MD-38: (nv-stx5's C1 amendment) every named key answers, an absent one explicitly
                out.push(
                    rows.remove(s)
                        .ok_or(Halt::Failed("a named key unanswered"))?,
                );
            }
        }
        Ok(out)
    }

    /// One WARN per held interval of this tick (XO Q10 condition 3): its start and the events held behind it, no
    /// tenant data.
    fn warn_held(&self) {
        for (start, events) in &self.held {
            // SEAM-25 INV-BIL-32: the hold is visible, once per interval per tick, not per event
            tracing::warn!(
                provider = "cp-023",
                interval_start_ms = *start,
                held_events = *events,
                "billing intake: evidence for a closed interval is held at its cursor (no lent UsageCorrection ID left this tick, level-meter evidence awaiting its carry propagation, or a development-clock closure off production time)"
            );
        }
    }

    /// The plan's groups (module docs): one per producer (its cursors, batches and gaps), then the partition's.
    fn groups(
        &self,
        part: u16,
        plan: &Plan,
        stored: &StoredCursors,
        lent: &mut LentPools,
        corrected: &BTreeSet<u64>,
    ) -> Result<Vec<Group>, Halt> {
        let LentPools {
            gaps: gap_ids,
            corrections: corr_ids,
            reconciliations: rec_ids,
        } = lent;
        let mut by_producer: BTreeMap<ProducerId, Group> = BTreeMap::new();
        let mut tail = Group::default();
        for (&(producer, epoch), c) in &plan.producers {
            let key = CursorKey::Producer {
                producer,
                boot_epoch: epoch,
            };
            let (_, body) = c.to_record();
            let w = Self::cas(
                &self.cursor_key(&key)?,
                INTAKE_CURSOR_SCHEMA_ID,
                &encode_cursor(&body)?,
                stored.revisions.get(&key).copied(),
            )?;
            by_producer.entry(producer).or_default().push(w);
        }
        if let Some(&order) = plan.partitions.get(&part) {
            let key = CursorKey::Partition(part);
            let body = IntakeCursor {
                cursor_kind: CURSOR_KIND_PARTITION,
                last_applied_order: order,
                ..IntakeCursor::default()
            };
            let w = Self::cas(
                &self.cursor_key(&key)?,
                INTAKE_CURSOR_SCHEMA_ID,
                &encode_cursor(&body)?,
                stored.revisions.get(&key).copied(),
            )?;
            tail.push(w);
            // SEAM-25 INV-BIL-03: the ack is the partition's new cursor, in the same transaction as its CAS
            tail.ack = Some(ConsumerAck {
                consumer: CONSUMER.to_owned(),
                partition: part,
                order,
                namespace_id: Some(hex(&self.namespace)),
            });
        }
        let mut total: BTreeMap<UsageKey, (Quantity, i64)> = BTreeMap::new();
        for (key, batch) in &plan.batches {
            let g = match key {
                CursorKey::Producer { producer, .. } => by_producer.entry(*producer).or_default(),
                CursorKey::Partition(_) => &mut tail,
                CursorKey::Closer => return Err(Halt::Failed("a closer cursor in an intake plan")),
            };
            let mut b = batch.clone();
            b.rows_digest =
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &b.digest_input())
                    .as_ref()
                    .to_vec();
            for r in &b.rows {
                let k = records::row_key(r).map_err(|_| Halt::Failed("a batch row"))?;
                let q = Quantity::parse_canonical(&r.quantity)
                    .map_err(|_| Halt::Failed("a batch quantity"))?;
                add_usage(&mut total, k, q, r.level_delta)?;
                if !corrected.contains(&r.interval_start_ms) {
                    add_usage(&mut g.usage, k, q, r.level_delta)?;
                    continue;
                }
                // SEAM-25 INV-BIL-32: (S4.20 P2-5, §3.12.3) a production-closed interval's row is never edited: the
                // series' delta becomes one linked UsageCorrection, in this cursor's group (its CAS's commit)
                if !nonzero(r) {
                    continue;
                }
                // SEAM-25 INV-BIL-32: (§3.12.3) defensive; the cut holds level-meter evidence until the carry propagation lands (P3)
                if level_component(r) {
                    return Err(Halt::Failed(
                        "level-meter evidence for a production-closed interval",
                    ));
                }
                // SEAM-02 INV-DM-24: the correction's ID is one the host's kernel lent to this tick, never derived
                if corr_ids.is_empty() {
                    return Err(Halt::Failed("a correction without a lent ID"));
                }
                let id = corr_ids.remove(0);
                let c = self.intake_correction(id, r, key, batch, part)?;
                // (S4.20 P5a) written at its commit through the ONE writer, with its index row and the sequence move
                g.push_correction(c);
                g.corrected.insert(r.interval_start_ms);
            }
            let body = records::encode_usage_batch(&b)
                .map_err(|_| Halt::Failed("a UsageBatch over its bound"))?;
            g.push(Self::write(
                &self.batch_key(key, b.to_position)?,
                USAGE_BATCH_SCHEMA_ID,
                &body,
                WriteKind::Insert,
                None,
            )?);
        }
        // every applied delta is in exactly one cursor's batch: the batches add up to the plan's totals
        let want: BTreeMap<UsageKey, (Quantity, i64)> = plan
            .usage
            .iter()
            .filter(|(_, d)| d.quantity.0 != 0 || d.level_delta != 0)
            .map(|(k, d)| (*k, (d.quantity, d.level_delta)))
            .collect();
        total.retain(|_, (q, l)| q.0 != 0 || *l != 0);
        if total != want {
            return Err(Halt::Failed("the plan's batches and totals disagree"));
        }
        for g in &plan.gaps {
            // SEAM-02 INV-DM-24: the gap's ID is one the host's kernel lent to this tick, never derived from the gap
            if gap_ids.is_empty() {
                return Err(Halt::Failed("a gap without a lent ID"));
            }
            let id = gap_ids.remove(0);
            let w = Self::write(
                &self.gap_key(&id)?,
                GAP_RECORD_SCHEMA_ID,
                &encode_gap(g)?,
                WriteKind::Insert,
                None,
            )?;
            // a producer's gap travels with that producer's cursors, every other with the partition cursor
            let owner = <[u8; 16]>::try_from(g.producer_id.as_slice())
                .ok()
                .and_then(|b| ProducerId::from_bytes(b).ok())
                .filter(|p| by_producer.contains_key(p));
            match owner {
                Some(p) => by_producer.entry(p).or_default().push(w),
                None => tail.push(w),
            }
        }
        if !plan.reconciliations.is_empty() {
            // SEAM-25 OD-BIL-24: (b) a ReconcileDelta whose snapshot precedes a restore-rebaseline (a gap of that
            // reason, stored or in this plan, starting after its effective_ms) is kept without a proposal
            let restores: Vec<i64> = super::closer::read_gaps(self)?
                .iter()
                .chain(&plan.gaps)
                .filter(|g| g.reason == gap_reason::RESTORE_REBASELINE)
                .map(|g| g.from_ms)
                .collect();
            for r in &plan.reconciliations {
                // SEAM-02 INV-DM-24: (XO ruling 24 Nov (0x009A tick lend, ≤4)) the reconciliation's ID is one the host's
                // kernel lent to this tick, never derived; the cut left one for each body
                if rec_ids.is_empty() {
                    return Err(Halt::Failed("a reconcile body without a lent ID"));
                }
                let id = rec_ids.remove(0);
                let rebaselined = restores.iter().any(|from| *from > r.effective_ms);
                // SEAM-25 INV-BIL-03: (S4.20 P5a c3) in the partition's group, the commit of its cursor's CAS: applied
                // with the evidence position that carries it, exactly once
                tail.push_reconciliation(self.intake_reconciliation(id, r, rebaselined)?);
            }
        }
        let mut out: Vec<Group> = by_producer.into_values().collect();
        out.push(tail);
        Ok(out)
    }

    /// (S4.20 P5a c3, CT-BIL-41 intake half) The Reconciliation document (BillingDocument `0x1E` doc_kind 4) the intake
    /// appends for the SEAM-21 reconcile body `r` under the lent ReconciliationId `id`: its source (the
    /// QuotaReconciliationId, generation, effective_ms and bucket) and one proposal per reconciled meter whose drift sums
    /// to non-zero, `(meter, bucket, the interval holding effective_ms, δ = drift)`, none when `rebaselined` (OD-BIL-24
    /// (b)). Its `corrections_seq` is set at commit, from the sequence that commit reads.
    fn intake_reconciliation(
        &self,
        id: [u8; 16],
        r: &ReconcileDelta,
        rebaselined: bool,
    ) -> Result<BillingDocument, Halt> {
        let (t0, t1) = self.interval.bounds(r.effective_ms).ok_or(Halt::Failed(
            "a reconcile body's effective_ms outside the ledger",
        ))?;
        let mut drift: BTreeMap<u16, i64> = BTreeMap::new();
        for d in &r.drift {
            let m = u16::try_from(d.meter_ordinal)
                .ok()
                .and_then(|o| by_ordinal(MeterOrdinal(o)))
                .filter(|m| RECONCILED_METERS.contains(&m.id.as_str()))
                // SEAM-25 INV-BIL-12: (S4.20 P5a c3) a drift entry of another meter is malformed evidence:
                // `evidence::decode` already refused it (the cursor stops, BIL_EVIDENCE_REJECTED), so this only fails
                // closed, nothing written
                .ok_or(Halt::Failed(
                    "a reconcile drift of a meter ADM does not map",
                ))?;
            let e = drift.entry(m.ordinal.0).or_insert(0);
            *e = e
                .checked_add(d.delta)
                .ok_or(Halt::Failed("a reconcile drift sum past i64"))?;
        }
        let proposals: Vec<ProposedCorrection> = if rebaselined {
            Vec::new()
        } else {
            let start = u64::try_from(t0).map_err(|_| Halt::Failed("an interval start"))?;
            drift
                .into_iter()
                .filter(|(_, delta)| *delta != 0)
                .map(|(m, delta)| ProposedCorrection {
                    meter_ordinal: u32::from(m),
                    bucket_id: r.bucket_id.clone(),
                    interval_start_ms: start,
                    delta,
                    // a drift proposal reads no level: δ is SEAM-21's drift itself
                    ledger_level: 0,
                    adm_level: 0,
                })
                .collect()
        };
        // SEAM-25 INV-BIL-12: (as the create route) a body past the bound is refused with nothing written; two meters
        // per delta keep the intake far below it
        if proposals.len() > MAX_RECONCILIATION_PROPOSALS {
            return Err(Halt::Failed("more proposals than a reconciliation holds"));
        }
        if rebaselined {
            tracing::info!(
                provider = "cp-023",
                namespace = %hex(&self.namespace),
                generation = r.reconciliation_generation,
                "billing intake: a reconcile body precedes a restore-rebaseline; kept without a proposal (OD-BIL-24 (b))"
            );
        }
        let actor = self
            .request
            .principal
            .as_ref()
            .map(|p| p.principal_id.clone())
            .filter(|p| p.len() == 16 && p.iter().any(|b| *b != 0))
            .ok_or(Halt::Failed("a tick principal without its ID"))?;
        Ok(BillingDocument {
            doc_kind: DOC_KIND_RECONCILIATION,
            tenant_id: self.tenant.to_vec(),
            doc_id: id.to_vec(),
            namespace_id: self.namespace.to_vec(),
            actor,
            // no client request made it: no key fingerprint (records::check_billing_document)
            idempotency_key: String::new(),
            reconciliation: Some(ReconciliationBody {
                interval_start_ms: u64::try_from(t0)
                    .map_err(|_| Halt::Failed("an interval start"))?,
                interval_end_ms: u64::try_from(t1).map_err(|_| Halt::Failed("an interval end"))?,
                buckets_compared: 1,
                proposals,
                created_at_ms: self.read_ms,
                corrections_seq: 0,
                source_reconciliation_id: r.reconciliation_id.clone(),
                source_generation: r.reconciliation_generation,
                source_effective_ms: r.effective_ms,
                source_bucket_id: r.bucket_id.clone(),
            }),
            ..BillingDocument::default()
        })
    }

    /// (S4.20 P5a c3) The insert of intake-made reconciliation `d` under `tenant ‖ 0x1E ‖ 4 ‖ namespace_id ‖ doc_id`.
    fn reconciliation_write(&self, d: &BillingDocument) -> Result<RecordWrite, Halt> {
        let id = <[u8; 16]>::try_from(d.doc_id.as_slice())
            .map_err(|_| Halt::Failed("a reconciliation ID"))?;
        let kind = u8::try_from(DOC_KIND_RECONCILIATION)
            .map_err(|_| Halt::Failed("a BillingDocument kind"))?;
        let ns = self.namespace;
        let key = self.key(FAMILY_DOCUMENT, |k| {
            let bad = |_| Halt::Failed("a reconciliation key ID");
            k.u8(kind).id(&ns).map_err(bad)?.id(&id).map_err(bad)?;
            Ok(())
        })?;
        let body = records::encode_billing_document(d)
            .map_err(|_| Halt::Failed("a reconciliation its own check refuses"))?;
        // SEAM-25 INV-BIL-10: inserted once, never replaced
        Self::write(
            &key,
            BILLING_DOCUMENT_SCHEMA_ID,
            &body,
            WriteKind::Insert,
            None,
        )
    }

    /// The plan's commits (module docs).
    fn commit_plan(
        &mut self,
        part: u16,
        plan: &Plan,
        stored: &StoredCursors,
        lent: &mut LentPools,
        corrected: &BTreeSet<u64>,
    ) -> Result<(), Halt> {
        let groups = self.groups(part, plan, stored, lent, corrected)?;
        // pack in order: a group never splits, and the last (the partition's, with the ack) closes the last commit
        let mut commits: Vec<Group> = Vec::new();
        let mut open = Group::default();
        for g in groups {
            if g.is_empty() {
                continue;
            }
            let fits = |into: &Group, g: &Group| {
                let keys = into
                    .usage
                    .keys()
                    .chain(g.usage.keys())
                    .collect::<BTreeSet<_>>();
                // each commit also writes the 0x17 row of every interval its IntervalUsage rows fall in
                let intervals = keys
                    .iter()
                    .map(|k| k.interval_start_ms)
                    .collect::<BTreeSet<_>>()
                    .len();
                let rows = keys.len() + intervals;
                // (S4.20 P5a) and two rows per correction with one sequence move
                let n = into.corrections.len() + g.corrections.len();
                let (seq_writes, seq_bytes) = if n == 0 {
                    (0, 0)
                } else {
                    (2 * n + 1, SEQUENCE_WRITE_BYTES)
                };
                // (S4.20 P5a c3) and one insert per reconciliation (its bytes are in the groups')
                let recs = into.reconciliations.len() + g.reconciliations.len();
                into.writes.len() + g.writes.len() + rows + seq_writes + recs <= MAX_COMMIT_WRITES
                    && into.bytes + g.bytes + rows * USAGE_WRITE_BYTES + seq_bytes <= COMMIT_BYTES
            };
            if !fits(&Group::default(), &g) {
                return Err(Halt::Failed("one cursor's records exceed one commit"));
            }
            if !fits(&open, &g) {
                commits.push(std::mem::take(&mut open));
            }
            open.bytes = open.bytes.saturating_add(g.bytes);
            open.writes.extend(g.writes);
            open.corrected.extend(g.corrected);
            open.corrections.extend(g.corrections);
            open.reconciliations.extend(g.reconciliations);
            for (k, (q, l)) in g.usage {
                add_usage(&mut open.usage, k, q, l)?;
            }
            if g.ack.is_some() {
                open.ack = g.ack;
            }
        }
        if !open.is_empty() {
            commits.push(open);
        }
        for c in commits {
            let recs = u64::try_from(c.reconciliations.len()).unwrap_or(u64::MAX);
            self.commit(c, &plan.intervals)?;
            self.report.committed = self.report.committed.saturating_add(1);
            self.report.reconciliations = self.report.reconciliations.saturating_add(recs);
        }
        Ok(())
    }

    /// One commit: its IntervalUsage and IntervalStatus rows read by key, then the transaction. `unqualified` is the
    /// plan's `evidence_unqualified` per interval.
    fn commit(&self, c: Group, unqualified: &BTreeMap<u64, bool>) -> Result<(), Halt> {
        let extra = c.correction_writes();
        let mut writes = c.writes;
        // SEAM-25 INV-BIL-32: (S4.20 P5a, XO G1/G2) the commit's corrections through the ONE writer, with their index
        // rows and the sequence move from the value read now: a concurrent accept or tick that moved it since makes
        // this commit lose its compare-and-set (MD_CONFLICT), nothing applied, and the next tick re-plans
        if !c.corrections.is_empty() || !c.reconciliations.is_empty() {
            let seq = self.read_sequence()?;
            let rows = self.correction_inserts(&c.corrections, seq)?;
            if rows.len() != extra {
                return Err(Halt::Failed(
                    "the writer's rows and the plan's count disagree",
                ));
            }
            writes.extend(rows);
            // SEAM-25 INV-BIL-12: (S4.20 P5a c3, XO G1) an intake-made reconciliation records the correction sequence
            // as this commit leaves it (the value read plus this commit's own corrections): the accept compare-and-sets
            // from exactly it, so a correction appended after this commit makes its proposals stale, refused at accept
            let after = u64::try_from(c.corrections.len())
                .ok()
                .and_then(|n| seq.value.checked_add(n))
                .ok_or(Halt::Failed("a correction sequence past u64"))?;
            for mut d in c.reconciliations {
                if let Some(r) = d.reconciliation.as_mut() {
                    r.corrections_seq = after;
                }
                writes.push(self.reconciliation_write(&d)?);
            }
        }
        let keys: Vec<(UsageKey, Vec<u8>)> = c
            .usage
            .keys()
            .map(|k| Ok((*k, self.usage_key(k)?)))
            .collect::<Result<_, Halt>>()?;
        let whole: Vec<Vec<u8>> = keys.iter().map(|(_, k)| k.clone()).collect();
        let rows = self.point_read(FAMILY_USAGE, &whole)?;
        for ((k, full), row) in keys.iter().zip(&rows) {
            let (q, l) = c.usage.get(k).copied().unwrap_or((Quantity(0), 0));
            let (mut u, revision) = if row.absent {
                (IntervalUsage::zero(), None)
            } else {
                let body = unhex(&row.value)
                    .ok_or(Halt::Failed("an IntervalUsage value that is not hex"))?;
                let u = records::decode_interval_usage(&body)
                    .map_err(|_| Halt::Failed("an IntervalUsage body"))?;
                (u, Some(row.revision))
            };
            u.add(q, l)
                .map_err(|_| Halt::Failed("an IntervalUsage sum overflows"))?;
            let body = records::encode_interval_usage(&u)
                .map_err(|_| Halt::Failed("an IntervalUsage body"))?;
            writes.push(Self::cas(full, INTERVAL_USAGE_SCHEMA_ID, &body, revision)?);
        }
        // SEAM-25 INV-BIL-32: the 0x17 row of each interval this commit applies to, in the cursor CAS's transaction
        let starts: BTreeSet<u64> = c.usage.keys().map(|k| k.interval_start_ms).collect();
        let all: BTreeSet<u64> = starts.union(&c.corrected).copied().collect();
        for (start, row) in self.read_status(&all)? {
            if c.corrected.contains(&start) {
                // SEAM-25 INV-BIL-32: (S4.20 P2-5, condition (5)) a correction is written only for an interval this
                // tick has just read production-closed (correction_allowed: monotonic, so no race); Open, Closing, a
                // development-clock closure or an absent row refuses the whole commit, and no correction is written
                if !correction_allowed(row.stored.as_ref().map(|(s, _)| s)) {
                    return Err(Halt::Failed(
                        "a correction for an interval that is not production-closed",
                    ));
                }
                continue;
            }
            let unq = unqualified.get(&start).copied().unwrap_or(false);
            if let Some(w) = self.status_write(&row, unq)? {
                writes.push(w);
            }
        }
        let body = RecordsCommit { writes, ack: c.ack };
        let _: CommitAnswer = self.call(OPERATION_RECORDS_COMMIT, to_json(&body)?)?;
        Ok(())
    }
}

pub(super) fn encode_cursor(c: &IntakeCursor) -> Result<Vec<u8>, Halt> {
    records::encode_intake_cursor(c).map_err(|_| Halt::Failed("an IntakeCursor body"))
}

pub(super) fn encode_gap(g: &GapRecord) -> Result<Vec<u8>, Halt> {
    records::encode_gap_record(g).map_err(|_| Halt::Failed("a GapRecord body"))
}

#[cfg(test)]
pub(crate) mod tests;
