//! S4.20 P1b-3c1: CP-023's `GET /v1/tenants/{tenant_id}/billing/usage?namespace_id=…` (SEAM-25 §3.25; the SEAM-17
//! co-owner nv-stx's condition 7, the SEAM-03 owner nv-stx5's `records.read` C1-C6 and the SEAM-25 owner's rulings 1-4,
//! all of 19 November 2026). CP-023 keeps no ledger of its own (INV-BIL-26): every row it answers is storage's, read
//! through the agent's host method `0x0101` inside the open dispatch, on the dispatch's own chain.
//!
//! - **Target.** The agent builds the chain `[path tenant, namespace_id]` (the path's tenant only when it is the
//!   session's home tenant) and forwards the other query words as field 7. Every nested call carries that chain, the
//!   dispatch's request ID, principal (field 4), deadline and principal state generation (field 14), and no field 3.
//! - **Who.** `limits::caller_in`'s pre-check (a principal homed in the chain's tenant), then (ruling 2) the rule of
//!   `tenants.limits.get`: only the tenant's Active root reads it. CP-023 cannot tell a root from another principal of
//!   the tenant, so it asks CP-019, which decides it: the namespace's `metadata.namespace_limits.get` on the same chain
//!   (CP-019's owner check serves the tenant's Active root only, XO ruling of 14 November 2026, and storage's grant
//!   refuses a namespace of another tenant, concealed). Any refusal there is answered as CP-019 gave it, with nothing
//!   read; its view is discarded. No catalogue role is added (SEAM-14 §3.9's tenant billing roles are a follow-up).
//! - **Query** (ruling 1). `from` and `to` (epoch ms, canonical decimals) are required, `from` floored to the ledger
//!   interval, at most [`MAX_INTERVALS`] intervals; `meter` (a base-catalogue meter ID) and `limit` (1..=[`MAX_LIMIT`],
//!   default [`DEFAULT_LIMIT`]) are optional, and so is the opaque `after` cursor. `bucket_id`, `principal_id`,
//!   `granularity` and `state` are `ERR_FEATURE_PLANNED`; any other word, a repeated one or a bad value is
//!   `MGT_FIELD_INVALID` (SEAM-17 §3.5: an unknown filter is `validation_failed`).
//! - **Usage.** The cells `(interval_start, meter_ordinal)` of the window are walked in order, one `records.read` of
//!   0x16 IntervalUsage per cell with prefix `interval ‖ meter ‖ namespace` (the family's key order, as the intake
//!   builds it), at most [`MAX_CELL_READS`] reads a page. Once a page holds `limit` rows the walk only looks ahead for
//!   one more row, so `next` is absent when nothing follows. The cursor binds the namespace, window and meter filter
//!   and names the cell and the last key suffix read, versioned; any other is `MGT_INVALID_CURSOR`.
//! - **Gaps** (ruling 3). The first page (no cursor) also carries the namespace's 0x1A GapRecords that overlap the
//!   window, at most [`MAX_GAPS`] (`gaps_truncated` when more exist or the reads ran out), with the record's own fields
//!   and the key's `gap_id`.
//! - **Answer** (ruling 4). `provisional: true` (nothing is closed before P2), no watermark. A row that does not decode
//!   fails the read (`ERR_INTERNAL`, one ERROR line): a row is never skipped (INV-BIL-04).

use nv_stx_billing::ledger::{LedgerInterval, PRINCIPAL_KIND_ANONYMOUS, PRINCIPAL_KIND_PRINCIPAL};
use nv_stx_billing::meter::{self, CATALOGUE_V1, MeterOrdinal};
use nv_stx_billing::records::{self, gap_reason};
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_metadata::key::{AdminScope, KeyBuf, read_header};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::provider_records::{
    OPERATION_RECORDS_READ, RecordRow, RecordsRead, RecordsReadAnswer, hex, unhex,
};
use nv_stx_types::id::{BucketId, GapRecordId, NamespaceId, PrincipalId, ProducerId, TenantId};
use serde::Serialize;

use crate::limits;
use crate::security_profile::{Forwarded, MetadataForward};

/// `GET /v1/tenants/{tenant_id}/billing/usage` (the registry row; the agent's `OP_TENANT_BILLING_USAGE_GET`).
pub const OPERATION: &str = "tenants.billing.usage.get";
/// Most ledger intervals one window spans (ruling 1).
pub const MAX_INTERVALS: u64 = 24;
/// Most IntervalUsage cell reads one page makes (ruling 1).
pub const MAX_CELL_READS: usize = 64;
/// Most usage rows a page answers (ruling 1; storage's `records.read` bound).
pub const MAX_LIMIT: u32 = 256;
/// The page size when `limit` is absent.
pub const DEFAULT_LIMIT: u32 = 100;
/// Most GapRecords the first page answers (ruling 1).
pub const MAX_GAPS: usize = 256;
/// Most GapRecord reads the first page makes.
const MAX_GAP_READS: usize = 4;
/// The query words SEAM-25 §3.25 names that P1 does not serve yet (ruling 1).
const PLANNED: [&str; 4] = ["bucket_id", "principal_id", "granularity", "state"];
/// SEAM-25 §3.24 `0x16` IntervalUsage.
const FAMILY_USAGE: u8 = 0x16;
/// SEAM-25 §3.24 `0x1A` GapRecord.
const FAMILY_GAP: u8 = 0x1A;
/// The cursor's layout version (its first byte).
const CURSOR_VERSION: u8 = 1;
/// The cursor's fixed part: version, namespace, from, to, meter filter, cell interval, cell meter.
const CURSOR_FIXED: usize = 1 + 16 + 8 + 8 + 2 + 8 + 2;
/// Longest key suffix a cursor carries (an IntervalUsage suffix is 59 bytes).
const MAX_CURSOR_SUFFIX: usize = 128;

/// One usage row of the answer.
#[derive(Debug, Serialize)]
struct UsageItem {
    interval_start_ms: u64,
    meter: &'static str,
    bucket_id: Option<String>,
    principal_kind: &'static str,
    principal_id: Option<String>,
    quantity: String,
}

/// One gap of the answer (ruling 3: the record's own fields plus the key's ID).
#[derive(Debug, Serialize)]
struct GapItem {
    gap_id: String,
    reason: &'static str,
    from_ms: i64,
    to_ms: Option<i64>,
    reset_seen: bool,
    producer_id: Option<String>,
    boot_epoch: Option<String>,
}

/// `BillingUsageView` (components.v1.json).
#[derive(Debug, Serialize)]
struct View {
    tenant_id: String,
    namespace_id: String,
    interval_ms: u64,
    from_ms: u64,
    to_ms: u64,
    provisional: bool,
    usage: Vec<UsageItem>,
    gaps: Vec<GapItem>,
    gaps_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<String>,
}

/// The checked query (module docs, "Query").
#[derive(Debug, PartialEq, Eq)]
struct Query {
    /// Floored to the interval.
    from: u64,
    to: u64,
    meter: Option<MeterOrdinal>,
    after: Option<Vec<u8>>,
    limit: u32,
}

/// Where a page starts or the next one resumes: a cell and the last key suffix read in it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Position {
    cell: usize,
    after: Option<Vec<u8>>,
}

/// Why the read stopped with nothing answered.
enum Stop {
    /// This problem.
    Code(ErrorCode),
    /// CP-019's or storage's own answer, passed through.
    Answer(DispatchResponse),
}

/// A problem document for `code`, or a bare 500 if the registry cannot render one (logged; never a success).
fn refuse(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id).unwrap_or_else(|| {
        tracing::error!(code = %code, "cp-023: a billing usage refusal rendered no problem document");
        DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        }
    })
}

/// A row CP-023 cannot read fails the whole read (INV-BIL-04: never skipped), with one ERROR naming why.
fn broken(reason: &'static str) -> Stop {
    tracing::error!(
        reason,
        "cp-023: billing usage: a stored row does not decode; refused"
    );
    Stop::Code(err::ERR_INTERNAL)
}

/// A canonical ASCII decimal of at most 16 digits (the registry's pattern).
fn decimal(s: &str) -> Option<u64> {
    let canonical = !s.is_empty()
        && s.len() <= 16
        && s.bytes().all(|c| c.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    if canonical { s.parse().ok() } else { None }
}

/// Field 7 checked against the row's query schema (module docs, "Query").
fn parse_query(words: &[dispatch::PathParam], interval: u64) -> Result<Query, ErrorCode> {
    let invalid = mgt::MGT_FIELD_INVALID;
    let (mut from, mut to, mut meter, mut after, mut limit) = (None, None, None, None, None);
    for w in words {
        let slot = match w.name.as_str() {
            "from" => &mut from,
            "to" => &mut to,
            "meter" => &mut meter,
            "after" => &mut after,
            "limit" => &mut limit,
            // SEAM-17 INV-MGT-34: a named filter P1 does not serve is planned, never ignored
            n if PLANNED.contains(&n) => return Err(err::ERR_FEATURE_PLANNED),
            _ => return Err(invalid),
        };
        if slot.replace(w.value.as_str()).is_some() {
            return Err(invalid);
        }
    }
    let (from, to) = (
        from.and_then(decimal).ok_or(invalid)?,
        to.and_then(decimal).ok_or(invalid)?,
    );
    let from = from - from % interval;
    let span = MAX_INTERVALS.checked_mul(interval).ok_or(invalid)?;
    if to <= from || to - from > span {
        return Err(invalid);
    }
    let meter = meter
        .map(|m| meter::by_id(m).map(|r| r.ordinal).ok_or(invalid))
        .transpose()?;
    let limit = match limit {
        None => DEFAULT_LIMIT,
        Some(l) => decimal(l)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| (1..=MAX_LIMIT).contains(v))
            .ok_or(invalid)?,
    };
    let after = after
        .map(|a| unhex(a).ok_or(mgt::MGT_INVALID_CURSOR))
        .transpose()?;
    Ok(Query {
        from,
        to,
        meter,
        after,
        limit,
    })
}

/// One route dispatch's reads (module docs).
struct Run<'a> {
    request: &'a DispatchRequest,
    forward: &'a dyn MetadataForward,
    tenant: [u8; 16],
    namespace: [u8; 16],
}

impl Run<'_> {
    /// The nested request of `op` with `body`, on the dispatch's own chain: its request ID, principal (4), deadline and
    /// principal state generation (14), no field 3 (the agent compares 4 and 14 byte for byte and the chain).
    fn nested(&self, op: &str, body: Vec<u8>) -> DispatchRequest {
        DispatchRequest {
            request_id: self.request.request_id.clone(),
            operation: op.to_owned(),
            target_chain: self.request.target_chain.clone(),
            principal: self.request.principal.clone(),
            body,
            deadline_unix_ms: self.request.deadline_unix_ms,
            principal_state_generation: self.request.principal_state_generation,
            ..DispatchRequest::default()
        }
    }

    /// One nested call's 200, or the stop it gives: a refusal passed through, a read that never answered
    /// `ERR_DEPENDENCY_UNAVAILABLE` (it wrote nothing: retry).
    fn call(&self, op: &str, body: Vec<u8>) -> Result<DispatchResponse, Stop> {
        match self.forward.forward(&self.nested(op, body)) {
            Forwarded::Answered(r) if r.status == 200 => Ok(r),
            Forwarded::Answered(r) => Err(Stop::Answer(r)),
            Forwarded::NotSent | Forwarded::Unknown => {
                Err(Stop::Code(err::ERR_DEPENDENCY_UNAVAILABLE))
            }
        }
    }

    /// SEAM-14 INV-AUZ-62: (ruling 2) CP-019 decides who reads, as for `tenants.limits.get`: the namespace limits read
    /// serves the tenant's Active root only, and storage's grant conceals a namespace of another tenant.
    fn owner_check(&self) -> Result<(), Stop> {
        self.call(limits::INNER_NAMESPACE_GET, Vec::new())
            .map(|_| ())
    }

    /// One `records.read` of `family` under `prefix` after `after`, at most `limit` rows.
    fn read(
        &self,
        family: u8,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<RecordsReadAnswer, Stop> {
        let body = RecordsRead {
            family,
            namespace_id: hex(&self.namespace),
            keys: None,
            prefix: Some(hex(prefix)),
            after: after.map(hex),
            limit,
        };
        let body = serde_json::to_vec(&body).map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
        let r = self.call(OPERATION_RECORDS_READ, body)?;
        serde_json::from_slice(&r.body).map_err(|_| broken("a records.read answer"))
    }

    /// `header ‖ family` under the tenant, and the whole key of `build`'s suffix.
    fn key(
        &self,
        family: u8,
        build: impl FnOnce(&mut KeyBuf) -> Result<(), Stop>,
    ) -> Result<(usize, Vec<u8>), Stop> {
        let mut k = KeyBuf::administrative(AdminScope::Tenant(self.tenant), family)
            .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
        let header = k.as_bytes().len();
        build(&mut k)?;
        Ok((header, k.as_bytes().to_vec()))
    }

    /// A cell's suffix prefix `interval ‖ meter ‖ namespace` (the IntervalUsage key's lead, the intake's order).
    fn cell_prefix(&self, (start, meter): (u64, MeterOrdinal)) -> Result<Vec<u8>, Stop> {
        let ns = self.namespace;
        let (header, whole) = self.key(FAMILY_USAGE, |k| {
            k.u64(start)
                .u16(meter.0)
                .id(&ns)
                .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
            Ok(())
        })?;
        Ok(whole.get(header..).unwrap_or_default().to_vec())
    }

    /// A read row's whole key and its reader past the header.
    fn whole_key(&self, family: u8, row: &RecordRow) -> Result<Vec<u8>, Stop> {
        let (_, mut whole) = self.key(family, |_| Ok(()))?;
        whole.extend_from_slice(&unhex(&row.key).ok_or_else(|| broken("a key that is not hex"))?);
        Ok(whole)
    }

    /// One IntervalUsage row of `cell`.
    fn usage_item(&self, cell: (u64, MeterOrdinal), row: &RecordRow) -> Result<UsageItem, Stop> {
        let whole = self.whole_key(FAMILY_USAGE, row)?;
        let (_, mut r) = read_header(&whole).map_err(|_| broken("an IntervalUsage key"))?;
        let bad = |_| broken("an IntervalUsage key");
        let (start, meter, ns) = (
            r.u64().map_err(bad)?,
            r.u16().map_err(bad)?,
            r.id().map_err(bad)?,
        );
        if (start, MeterOrdinal(meter), ns) != (cell.0, cell.1, self.namespace) {
            return Err(broken("an IntervalUsage row outside its cell"));
        }
        let bucket = r.id_or_zero().map_err(bad)?;
        let kind = r.byte().map_err(bad)?;
        let principal = r.id_or_zero().map_err(bad)?;
        r.finish().map_err(bad)?;
        let principal_kind = match (u32::from(kind), principal) {
            (PRINCIPAL_KIND_PRINCIPAL, Some(_)) => "principal",
            (PRINCIPAL_KIND_ANONYMOUS, None) => "anonymous",
            _ => return Err(broken("an IntervalUsage principal")),
        };
        let body = unhex(&row.value).ok_or_else(|| broken("a value that is not hex"))?;
        let u =
            records::decode_interval_usage(&body).map_err(|_| broken("an IntervalUsage body"))?;
        let meter =
            meter::by_ordinal(cell.1).ok_or_else(|| broken("a meter outside the catalogue"))?;
        Ok(UsageItem {
            interval_start_ms: start,
            meter: meter.id.as_str(),
            bucket_id: bucket
                .map(|b| BucketId::from_bytes(b).map(|b| b.to_text()))
                .transpose()
                .map_err(|_| broken("a bucket ID"))?,
            principal_kind,
            principal_id: principal
                .map(|p| PrincipalId::from_bytes(p).map(|p| p.to_text()))
                .transpose()
                .map_err(|_| broken("a principal ID"))?,
            quantity: u.quantity,
        })
    }

    /// The page's usage rows from `start` and where the next page resumes (module docs, "Usage").
    fn usage(
        &self,
        cells: &[(u64, MeterOrdinal)],
        start: Position,
        limit: u32,
    ) -> Result<(Vec<UsageItem>, Option<Position>), Stop> {
        let want = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut items = Vec::new();
        let mut pos = start;
        for _ in 0..MAX_CELL_READS {
            let Some(&cell) = cells.get(pos.cell) else {
                return Ok((items, None));
            };
            let full = items.len() >= want;
            // a full page only looks ahead for one more row, so `next` is absent when nothing follows
            let ask = if full {
                1
            } else {
                u32::try_from(want - items.len()).unwrap_or(MAX_LIMIT)
            };
            let prefix = self.cell_prefix(cell)?;
            let a = self.read(FAMILY_USAGE, &prefix, pos.after.as_deref(), ask)?;
            if full {
                if !a.rows.is_empty() {
                    return Ok((items, Some(pos)));
                }
                pos = Position {
                    cell: pos.cell + 1,
                    after: None,
                };
                continue;
            }
            for row in &a.rows {
                if !unhex(&row.key).is_some_and(|k| k.starts_with(&prefix)) {
                    return Err(broken("an IntervalUsage row outside its prefix"));
                }
                items.push(self.usage_item(cell, row)?);
            }
            pos = match a.next {
                Some(n) => Position {
                    cell: pos.cell,
                    after: Some(unhex(&n).ok_or_else(|| broken("a resume key that is not hex"))?),
                },
                None => Position {
                    cell: pos.cell + 1,
                    after: None,
                },
            };
        }
        // the read budget ran out: resume where it stopped
        Ok((items, cells.get(pos.cell).map(|_| pos)))
    }

    /// One GapRecord row.
    fn gap_item(&self, row: &RecordRow) -> Result<(GapItem, records::GapRecord), Stop> {
        let whole = self.whole_key(FAMILY_GAP, row)?;
        let (_, mut r) = read_header(&whole).map_err(|_| broken("a GapRecord key"))?;
        let bad = |_| broken("a GapRecord key");
        if r.id().map_err(bad)? != self.namespace {
            return Err(broken("a GapRecord of another namespace"));
        }
        let id = r.id().map_err(bad)?;
        r.finish().map_err(bad)?;
        let body = unhex(&row.value).ok_or_else(|| broken("a value that is not hex"))?;
        let g = records::decode_gap_record(&body).map_err(|_| broken("a GapRecord body"))?;
        let producer = if g.producer_id.is_empty() {
            None
        } else {
            let p = <[u8; 16]>::try_from(g.producer_id.as_slice())
                .map_err(|_| broken("a producer ID"))?;
            Some(
                ProducerId::from_bytes(p)
                    .map_err(|_| broken("a producer ID"))?
                    .to_text(),
            )
        };
        let item = GapItem {
            gap_id: GapRecordId::from_bytes(id)
                .map_err(|_| broken("a gap ID"))?
                .to_text(),
            reason: reason_name(g.reason).ok_or_else(|| broken("a gap reason"))?,
            from_ms: g.from_ms,
            to_ms: (g.to_ms != 0).then_some(g.to_ms),
            reset_seen: g.reset_seen,
            boot_epoch: producer.as_ref().map(|_| g.boot_epoch.to_string()),
            producer_id: producer,
        };
        Ok((item, g))
    }

    /// The namespace's GapRecords overlapping `[from, to)`, at most [`MAX_GAPS`], and whether more exist.
    fn gaps(&self, from: u64, to: u64) -> Result<(Vec<GapItem>, bool), Stop> {
        let (from, to) = (
            i64::try_from(from).unwrap_or(i64::MAX),
            i64::try_from(to).unwrap_or(i64::MAX),
        );
        let mut out = Vec::new();
        let mut after: Option<Vec<u8>> = None;
        for _ in 0..MAX_GAP_READS {
            let a = self.read(FAMILY_GAP, &self.namespace, after.as_deref(), MAX_LIMIT)?;
            for row in &a.rows {
                let (item, g) = self.gap_item(row)?;
                if g.from_ms < to && (g.to_ms == 0 || g.to_ms > from) {
                    if out.len() == MAX_GAPS {
                        return Ok((out, true));
                    }
                    out.push(item);
                }
            }
            match a.next {
                Some(n) => {
                    after = Some(unhex(&n).ok_or_else(|| broken("a resume key that is not hex"))?);
                }
                None => return Ok((out, false)),
            }
        }
        // more GapRecords than the reads reach: say so, never claim the list is whole
        Ok((out, true))
    }
}

/// SEAM-25 §3.11's gap reason names.
fn reason_name(code: u32) -> Option<&'static str> {
    use gap_reason::{
        ATTRIBUTION_OVERFLOW, CUMULATIVE_MISMATCH, FEED_RESET, METERING_DISABLED, PRODUCER_RESTART,
        PRODUCER_SILENT, RESTORE_REBASELINE,
    };
    Some(match code {
        PRODUCER_RESTART => "producer-restart",
        PRODUCER_SILENT => "producer-silent",
        CUMULATIVE_MISMATCH => "cumulative-mismatch",
        FEED_RESET => "feed-reset",
        METERING_DISABLED => "metering-disabled",
        RESTORE_REBASELINE => "restore-rebaseline",
        ATTRIBUTION_OVERFLOW => "attribution-overflow",
        _ => return None,
    })
}

/// The window's cells in key order: each interval start, then each meter (the one asked, or every catalogue meter).
fn cells_of(q: &Query, interval: u64) -> Vec<(u64, MeterOrdinal)> {
    let mut meters: Vec<MeterOrdinal> = match q.meter {
        Some(m) => vec![m],
        None => CATALOGUE_V1.iter().map(|r| r.ordinal).collect(),
    };
    meters.sort_unstable();
    let mut out = Vec::new();
    let mut start = q.from;
    while start < q.to {
        out.extend(meters.iter().map(|m| (start, *m)));
        start = start.saturating_add(interval);
    }
    out
}

/// The cursor's filter part: version, namespace, window and meter filter (0 = every meter).
fn cursor_filter(ns: &[u8; 16], q: &Query) -> Vec<u8> {
    let mut b = Vec::with_capacity(CURSOR_FIXED);
    b.push(CURSOR_VERSION);
    b.extend_from_slice(ns);
    b.extend_from_slice(&q.from.to_be_bytes());
    b.extend_from_slice(&q.to.to_be_bytes());
    b.extend_from_slice(&q.meter.map_or(0, |m| m.0).to_be_bytes());
    b
}

/// The opaque cursor of `pos` (lowercase hex).
fn encode_cursor(
    ns: &[u8; 16],
    q: &Query,
    cells: &[(u64, MeterOrdinal)],
    pos: &Position,
) -> Option<String> {
    let (start, meter) = cells.get(pos.cell)?;
    let mut b = cursor_filter(ns, q);
    b.extend_from_slice(&start.to_be_bytes());
    b.extend_from_slice(&meter.0.to_be_bytes());
    b.extend_from_slice(pos.after.as_deref().unwrap_or_default());
    Some(hex(&b))
}

/// The position a cursor names, when it is this query's: the same version, namespace, window and filter, a cell of the
/// window and a key suffix under that cell's prefix (`MGT_INVALID_CURSOR` otherwise, one answer for every cause).
fn decode_cursor(
    run: &Run<'_>,
    q: &Query,
    cells: &[(u64, MeterOrdinal)],
    raw: &[u8],
) -> Result<Position, Stop> {
    let invalid = || Stop::Code(mgt::MGT_INVALID_CURSOR);
    let filter = cursor_filter(&run.namespace, q);
    let rest = raw.strip_prefix(filter.as_slice()).ok_or_else(invalid)?;
    let (start, rest) = rest.split_first_chunk::<8>().ok_or_else(invalid)?;
    let (meter, suffix) = rest.split_first_chunk::<2>().ok_or_else(invalid)?;
    let cell_key = (
        u64::from_be_bytes(*start),
        MeterOrdinal(u16::from_be_bytes(*meter)),
    );
    let cell = cells
        .iter()
        .position(|c| *c == cell_key)
        .ok_or_else(invalid)?;
    if suffix.is_empty() {
        return Ok(Position { cell, after: None });
    }
    let prefix = run.cell_prefix(cell_key)?;
    if suffix.len() > MAX_CURSOR_SUFFIX || !suffix.starts_with(&prefix) {
        return Err(invalid());
    }
    Ok(Position {
        cell,
        after: Some(suffix.to_vec()),
    })
}

/// The route's answer for `request` over `forward`, at the ledger `interval` the intake cuts (module docs).
#[must_use]
pub fn route(
    request: &DispatchRequest,
    forward: &dyn MetadataForward,
    interval: LedgerInterval,
) -> DispatchResponse {
    let id = <[u8; 16]>::try_from(request.request_id.as_slice()).unwrap_or([0; 16]);
    match answer(request, forward, interval) {
        Ok(r) | Err(Stop::Answer(r)) => r,
        Err(Stop::Code(code)) => refuse(code, &id),
    }
}

fn answer(
    request: &DispatchRequest,
    forward: &dyn MetadataForward,
    interval: LedgerInterval,
) -> Result<DispatchResponse, Stop> {
    // the chain is exactly [tenant, namespace] (records.read's ROUTE origin needs no other)
    let Some((tenant, Some(namespace))) = limits::target_of(&request.target_chain, true) else {
        return Err(Stop::Code(err::ERR_MALFORMED_MESSAGE));
    };
    // SEAM-14 INV-AUZ-62: a pre-check only; a system principal or another tenant's never reads this tenant's usage
    limits::caller_in(request, &tenant).map_err(Stop::Code)?;
    let interval_ms = u64::try_from(interval.ms()).map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
    let q = parse_query(&request.query, interval_ms).map_err(Stop::Code)?;
    let run = Run {
        request,
        forward,
        tenant,
        namespace,
    };
    let cells = cells_of(&q, interval_ms);
    let start = match &q.after {
        Some(raw) => decode_cursor(&run, &q, &cells, raw)?,
        None => Position {
            cell: 0,
            after: None,
        },
    };
    run.owner_check()?;
    let (usage, next) = run.usage(&cells, start, q.limit)?;
    // ruling 1: GapRecords on the first page only
    let (gaps, gaps_truncated) = if q.after.is_none() {
        run.gaps(q.from, q.to)?
    } else {
        (Vec::new(), false)
    };
    let view = View {
        tenant_id: TenantId::from_bytes(tenant)
            .map_err(|_| Stop::Code(err::ERR_MALFORMED_MESSAGE))?
            .to_text(),
        namespace_id: NamespaceId::from_bytes(namespace)
            .map_err(|_| Stop::Code(err::ERR_MALFORMED_MESSAGE))?
            .to_text(),
        interval_ms,
        from_ms: q.from,
        to_ms: q.to,
        // ruling 4: nothing is closed before P2, and no watermark is answered until then
        provisional: true,
        usage,
        gaps,
        gaps_truncated,
        next: next.and_then(|p| encode_cursor(&namespace, &q, &cells, &p)),
    };
    let body = serde_json::to_vec(&view).map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
    Ok(DispatchResponse {
        status: 200,
        body,
        etag_revision: None,
        audit_ref: Vec::new(),
    })
}

#[cfg(test)]
mod tests;
