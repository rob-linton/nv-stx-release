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
//!      the tick) and left open, since the read answers no resume point to move a cursor to with its GapRecord.
//! 3. One INFO with namespaces, events, commits and conflicts. No audit row (the nested writes are the dispatch
//!    audit path's, condition 2).
//!
//! **Gap IDs.** A GapRecord's ID is one of the tick's `lent_ids` (kind 0x009B), drawn by the host's kernel, never
//! derived from the gap (SEAM-02 INV-DM-24). When a plan needs more than the lent IDs left, or carries a reconcile
//! body (no `Reconciliation` document is written yet), the batch is cut before the event that needs it: the cursor
//! stops before it and the next tick re-plans it with a fresh batch.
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

use std::collections::BTreeMap;

use nv_stx_billing::Quantity;
use nv_stx_billing::ledger::{
    Batch, CheckpointCursor, Cursors, LedgerInterval, OutboxEvent, Plan, plan_batch,
};
use nv_stx_billing::records::{
    self, CURSOR_KIND_PARTITION, CursorKey, GAP_RECORD_SCHEMA_ID, GapRecord,
    INTAKE_CURSOR_SCHEMA_ID, INTERVAL_USAGE_SCHEMA_ID, IntakeCursor, IntervalUsage,
    USAGE_BATCH_SCHEMA_ID, UsageKey,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::{AdminScope, KeyBuf, read_header};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse, ScopeKind, ScopeRef};
use nv_stx_mgmt_api::provider_records::{
    CommitAnswer, ConsumerAck, ConsumerNamespaces, ConsumerRead, ConsumerReadAnswer,
    MAX_COMMIT_WRITES, MAX_READ_EVENTS, NamespacePair, NamespacesAnswer,
    OPERATION_CONSUMER_NAMESPACES, OPERATION_CONSUMER_READ, OPERATION_RECORDS_COMMIT,
    OPERATION_RECORDS_READ, PartitionPage, RecordRow, RecordWrite, RecordsCommit, RecordsRead,
    RecordsReadAnswer, TickBody, WriteKind, hex, unhex,
};
use nv_stx_types::id::{GapRecordKind, IdKind, ProducerId};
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
const CURSOR_PAGE: u32 = 256;
const MAX_CURSOR_PAGES: usize = 64;
/// Most IntervalUsage keys one point read names (well inside the read's 256 rows and 1 MiB).
const USAGE_KEYS_PER_READ: usize = 64;
/// The bytes one commit body may take (the dispatch request bound is 1 MiB; JSON and hex leave this margin).
const COMMIT_BYTES: usize = 900 << 10;
/// What one write costs of [`COMMIT_BYTES`] besides its hex key and value.
const WRITE_OVERHEAD: usize = 96;
/// What one IntervalUsage write costs (its key, value and overhead, hex).
const USAGE_WRITE_BYTES: usize = 512;

const FAMILY_CURSOR: u8 = 0x14;
const FAMILY_BATCH: u8 = 0x15;
const FAMILY_USAGE: u8 = 0x16;
const FAMILY_GAP: u8 = 0x1A;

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
    /// Partitions whose batch was cut before a gap past the lent IDs or a reconcile body.
    pub deferred: u64,
    /// Partition pages answered with `feed_gap`, left open.
    pub feed_gaps: u64,
    /// Cursors the plans stopped (`BIL_EVIDENCE_*`).
    pub stopped: u64,
    /// Evidence skipped as already applied.
    pub duplicates: u64,
}

/// Why a namespace stops for this tick.
#[derive(Debug)]
enum Halt {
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
    let mut gap_ids = lent_gap_ids(&request.body);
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
        };
        match ns.run(&mut gap_ids) {
            Ok(()) => merge(&mut report, &ns.report),
            Err(Halt::Conflict | Halt::Unknown) => {
                // SEAM-25 INV-BIL-03: (nv-stx's condition 3) another tick won the CAS, or the outcome is unknown: this
                // namespace stops for this tick, counts nothing and is re-read from a fresh read next tick
                report.conflicts = report.conflicts.saturating_add(1);
                report.committed = report.committed.saturating_add(ns.report.committed);
                tracing::warn!(
                    provider = "cp-023",
                    namespace = %hex(&namespace),
                    "billing intake: a commit lost its CAS or its outcome is unknown; the namespace waits for the next tick"
                );
            }
            Err(h) => {
                report.committed = report.committed.saturating_add(ns.report.committed);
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
        feed_gaps = report.feed_gaps,
        "billing intake: tick"
    );
    report
}

fn merge(into: &mut TickReport, r: &TickReport) {
    into.events = into.events.saturating_add(r.events);
    into.committed = into.committed.saturating_add(r.committed);
    into.deferred = into.deferred.saturating_add(r.deferred);
    into.feed_gaps = into.feed_gaps.saturating_add(r.feed_gaps);
    into.stopped = into.stopped.saturating_add(r.stopped);
    into.duplicates = into.duplicates.saturating_add(r.duplicates);
}

/// The tick body's lent GapRecordIds (kind 0x009B), in order; none for an empty or unreadable body.
fn lent_gap_ids(body: &[u8]) -> Vec<[u8; 16]> {
    if body.is_empty() {
        return Vec::new();
    }
    let Ok(b) = serde_json::from_slice::<TickBody>(body) else {
        tracing::warn!(
            provider = "cp-023",
            "billing intake: the tick body does not decode; no gap IDs are lent"
        );
        return Vec::new();
    };
    b.lent_ids
        .iter()
        .filter(|l| l.kind == <GapRecordKind as IdKind>::KIND_CODE)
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
fn call<T: DeserializeOwned>(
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

fn to_json<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, Halt> {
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
struct NamespaceRun<'a> {
    request: &'a DispatchRequest,
    forward: &'a dyn MetadataForward,
    tenant: [u8; 16],
    namespace: [u8; 16],
    interval: LedgerInterval,
    report: TickReport,
}

/// The stored cursors of a namespace and each one's revision.
#[derive(Default)]
struct StoredCursors {
    cursors: Cursors,
    revisions: BTreeMap<CursorKey, u64>,
}

/// One cursor's group of writes (module docs).
#[derive(Default)]
struct Group {
    writes: Vec<RecordWrite>,
    usage: BTreeMap<UsageKey, (Quantity, i64)>,
    ack: Option<ConsumerAck>,
    bytes: usize,
}

impl Group {
    fn push(&mut self, w: RecordWrite) {
        self.bytes = self
            .bytes
            .saturating_add(w.key.len())
            .saturating_add(w.value.len())
            .saturating_add(WRITE_OVERHEAD);
        self.writes.push(w);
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

    fn call<T: DeserializeOwned>(&self, op: &str, body: Vec<u8>) -> Result<T, Halt> {
        call(self.forward, &nested(self.request, op, self.chain(), body))
    }

    /// `header ‖ family` of `family` under the namespace's tenant.
    fn header(&self, family: u8) -> Result<Vec<u8>, Halt> {
        Ok(
            KeyBuf::administrative(AdminScope::Tenant(self.tenant), family)
                .map_err(|_| Halt::Failed("a key header"))?
                .as_bytes()
                .to_vec(),
        )
    }

    fn key(
        &self,
        family: u8,
        build: impl FnOnce(&mut KeyBuf) -> Result<(), Halt>,
    ) -> Result<Vec<u8>, Halt> {
        let mut k = KeyBuf::administrative(AdminScope::Tenant(self.tenant), family)
            .map_err(|_| Halt::Failed("a key header"))?;
        build(&mut k)?;
        k.finish().map_err(|_| Halt::Failed("a key"))
    }

    fn cursor_key(&self, c: &CursorKey) -> Result<Vec<u8>, Halt> {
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

    fn gap_key(&self, id: &[u8; 16]) -> Result<Vec<u8>, Halt> {
        let ns = self.namespace;
        self.key(FAMILY_GAP, |k| {
            let bad = |_| Halt::Failed("a gap key ID");
            k.id(&ns).map_err(bad)?.id(id).map_err(bad)?;
            Ok(())
        })
    }

    /// The whole SEAM-03 value of `body` under `key`, owned as the key's (the tenant, no namespace).
    fn write(
        key: &[u8],
        schema_id: u16,
        body: &[u8],
        kind: WriteKind,
        revision: Option<u64>,
    ) -> Result<RecordWrite, Halt> {
        let (h, _) = validate_key(key).map_err(|_| Halt::Failed("a key the registry refuses"))?;
        let tenant = h.tenant.ok_or(Halt::Failed("a key without its tenant"))?;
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
    fn cas(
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

    fn run(&mut self, gap_ids: &mut Vec<[u8; 16]>) -> Result<(), Halt> {
        let stored = self.read_cursors()?;
        let read = ConsumerRead {
            consumer: CONSUMER.to_owned(),
            classes: vec![CLASS.to_owned()],
            limit: MAX_READ_EVENTS,
            max_bytes: READ_BYTES,
            start_partition: 0,
        };
        let answer: ConsumerReadAnswer = self.call(OPERATION_CONSUMER_READ, to_json(&read)?)?;
        for page in &answer.partitions {
            self.partition(page, &stored, gap_ids)?;
        }
        Ok(())
    }

    /// Every cursor row of the namespace, with its revision.
    fn read_cursors(&self) -> Result<StoredCursors, Halt> {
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
        }
        out.revisions.insert(key, row.revision);
        Ok(())
    }

    /// One partition page: its plan and the plan's commits.
    fn partition(
        &mut self,
        page: &PartitionPage,
        stored: &StoredCursors,
        gap_ids: &mut Vec<[u8; 16]>,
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
        let (plan, deferred) =
            self.plan(part, page.through, &events, &stored.cursors, gap_ids.len());
        if deferred {
            self.report.deferred = self.report.deferred.saturating_add(1);
        }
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
        self.commit_plan(part, &plan, stored, gap_ids)
    }

    /// The plan of one partition's `events` up to `through`, cut before the first event whose plan needs more gap IDs
    /// than `avail` or a reconcile body (module docs); `true` when it was cut.
    fn plan(
        &self,
        part: u16,
        through: u64,
        events: &[OutboxEvent],
        cursors: &Cursors,
        avail: usize,
    ) -> (Plan, bool) {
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
        let fits = |p: &Plan| p.gaps.len() <= avail && p.reconciliations.is_empty();
        let full = plan_batch(&batch_of(events.len()), cursors, self.interval);
        if fits(&full) {
            return (full, false);
        }
        if !full.reconciliations.is_empty() {
            tracing::warn!(
                provider = "cp-023",
                namespace = %hex(&self.namespace),
                partition = part,
                "billing intake: a reconcile body waits: no Reconciliation document is written yet (open)"
            );
        } else {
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
        let p = plan_batch(&batch_of(lo), cursors, self.interval);
        if fits(&p) {
            (p, true)
        } else {
            (Plan::default(), true)
        }
    }

    /// The plan's groups (module docs): one per producer (its cursors, batches and gaps), then the partition's.
    fn groups(
        &self,
        part: u16,
        plan: &Plan,
        stored: &StoredCursors,
        gap_ids: &mut Vec<[u8; 16]>,
    ) -> Result<Vec<Group>, Halt> {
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
                add_usage(&mut g.usage, k, q, r.level_delta)?;
                add_usage(&mut total, k, q, r.level_delta)?;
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
        let mut out: Vec<Group> = by_producer.into_values().collect();
        out.push(tail);
        Ok(out)
    }

    /// The plan's commits (module docs).
    fn commit_plan(
        &mut self,
        part: u16,
        plan: &Plan,
        stored: &StoredCursors,
        gap_ids: &mut Vec<[u8; 16]>,
    ) -> Result<(), Halt> {
        let groups = self.groups(part, plan, stored, gap_ids)?;
        // pack in order: a group never splits, and the last (the partition's, with the ack) closes the last commit
        let mut commits: Vec<Group> = Vec::new();
        let mut open = Group::default();
        for g in groups {
            if g.writes.is_empty() && g.ack.is_none() {
                continue;
            }
            let fits = |into: &Group, g: &Group| {
                let keys = into
                    .usage
                    .keys()
                    .chain(g.usage.keys())
                    .collect::<std::collections::BTreeSet<_>>()
                    .len();
                into.writes.len() + g.writes.len() + keys <= MAX_COMMIT_WRITES
                    && into.bytes + g.bytes + keys * USAGE_WRITE_BYTES <= COMMIT_BYTES
            };
            if !fits(&Group::default(), &g) {
                return Err(Halt::Failed("one cursor's records exceed one commit"));
            }
            if !fits(&open, &g) {
                commits.push(std::mem::take(&mut open));
            }
            open.bytes = open.bytes.saturating_add(g.bytes);
            open.writes.extend(g.writes);
            for (k, (q, l)) in g.usage {
                add_usage(&mut open.usage, k, q, l)?;
            }
            if g.ack.is_some() {
                open.ack = g.ack;
            }
        }
        if !open.writes.is_empty() || open.ack.is_some() {
            commits.push(open);
        }
        for c in commits {
            self.commit(c)?;
            self.report.committed = self.report.committed.saturating_add(1);
        }
        Ok(())
    }

    /// One commit: its IntervalUsage rows read by key, then the transaction.
    fn commit(&self, c: Group) -> Result<(), Halt> {
        let mut writes = c.writes;
        let keys: Vec<(UsageKey, Vec<u8>)> = c
            .usage
            .keys()
            .map(|k| Ok((*k, self.usage_key(k)?)))
            .collect::<Result<_, Halt>>()?;
        let hl = self.header(FAMILY_USAGE)?.len();
        let mut rows: BTreeMap<String, RecordRow> = BTreeMap::new();
        for chunk in keys.chunks(USAGE_KEYS_PER_READ) {
            let suffixes: Vec<String> = chunk
                .iter()
                .map(|(_, k)| hex(k.get(hl..).unwrap_or_default()))
                .collect();
            let body = RecordsRead {
                family: FAMILY_USAGE,
                namespace_id: hex(&self.namespace),
                keys: Some(suffixes),
                prefix: None,
                after: None,
                limit: u32::try_from(chunk.len()).unwrap_or(1),
            };
            let a: RecordsReadAnswer = self.call(OPERATION_RECORDS_READ, to_json(&body)?)?;
            if a.next.is_some() {
                return Err(Halt::Failed("an IntervalUsage read cut short"));
            }
            rows.extend(a.rows.into_iter().map(|r| (r.key.clone(), r)));
        }
        for (k, full) in &keys {
            let (q, l) = c.usage.get(k).copied().unwrap_or((Quantity(0), 0));
            let suffix = hex(full.get(hl..).unwrap_or_default());
            // SEAM-03 INV-MD-38: (nv-stx5's C1 amendment) every named key answers, an absent one explicitly
            let row = rows
                .get(&suffix)
                .ok_or(Halt::Failed("an IntervalUsage key unanswered"))?;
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
        let body = RecordsCommit { writes, ack: c.ack };
        let _: CommitAnswer = self.call(OPERATION_RECORDS_COMMIT, to_json(&body)?)?;
        Ok(())
    }
}

fn encode_cursor(c: &IntakeCursor) -> Result<Vec<u8>, Halt> {
    records::encode_intake_cursor(c).map_err(|_| Halt::Failed("an IntakeCursor body"))
}

fn encode_gap(g: &GapRecord) -> Result<Vec<u8>, Halt> {
    records::encode_gap_record(g).map_err(|_| Halt::Failed("a GapRecord body"))
}

#[cfg(test)]
pub(crate) mod tests;
