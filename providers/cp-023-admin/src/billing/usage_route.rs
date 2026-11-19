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
//! - **Interval state** (S4.20 P2-6; the SEAM-17 co-owner nv-stx's Q9 conditions 1-6 of 19 November 2026). Each page
//!   reads the window's 0x17 IntervalStatus rows by key in one `records.read` (at most 24 keys), counted against the
//!   [`MAX_CELL_READS`] budget. ROUTE reads 0x17 by key only (never 0x14, so not the closer cursor); an absent row, and
//!   a key storage conceals (another namespace's), reads `open`. Each usage row adds (additively; every P1 field keeps
//!   its name, type and meaning) its interval's `interval_state` (open, closing, closed, closed_with_gaps; clients
//!   treat an unknown value as provisional), its `labels` (gap and producer-silent with the count of that kind of
//!   GapRecord overlapping the interval, reconciliation-not-run, time-unqualified, development_clock) and its
//!   `provisional`: false only for a closed or closed_with_gaps interval that is not labelled development_clock or
//!   time-unqualified. A page whose window holds a gap-labelled interval also reads the GapRecords to count them.
//! - **Answer.** The view's `provisional` is false only when every interval of the window qualifies as above (a window
//!   of no interval is provisional). `watermark_ms` is the end of the window's leading run of production-closed
//!   intervals (closed or closed_with_gaps, not development_clock): the closer closes in order and moves its cursor
//!   only on such closures, so it is the closer cursor as the window sees it (capped at the window's end), from
//!   storage's rows and trusted time, never the wall clock (`s420p26_watermark_equals_the_closer_cursor` checks it
//!   against the 0x14 cursor the closer really writes). Absent means unknown: it is never answered as 0 or as the
//!   window's start. It is absent when the window's first interval is not production-closed, including when that
//!   interval's 0x17 row is missing or trimmed although the closer passed it: the derivation fails closed, below the
//!   cursor, never above it. Its 0x17 read is bounded by the window's interval count (one by-key read of at most
//!   [`MAX_INTERVALS`] keys), never an unbounded scan. A row that does not decode fails the read (`ERR_INTERNAL`, one
//!   ERROR line): a row is never skipped (INV-BIL-04).
//! - **Corrections** (S4.20 P2-5; the SEAM-17 co-owner nv-stx's `corrections[]` conditions 1-5 of 20 November 2026).
//!   Late evidence for a production-closed interval is a linked 0x1B UsageCorrection (SEAM-25 §3.12.3), never an edit
//!   of the closed row, which keeps its state, quantity and `provisional`. The answer adds (optionally: absent when the
//!   page holds none, so every earlier field, the cursor and the paging are unchanged) `corrections`: the page whose
//!   walk enters a production-closed interval (reads its first cell from the start) also reads that interval's
//!   corrections, one `records.read` of 0x1B by the exact `namespace ‖ interval` prefix (the only shape storage serves
//!   ROUTE; another namespace's prefix answers empty), out of the same [`MAX_CELL_READS`] budget, so they ride the page
//!   of the interval they reference and no other. A page with no room for an interval that holds corrections (already
//!   `limit` rows, or its corrections would pass [`MAX_CORRECTIONS`]) ends before it and the next page enters it; a
//!   full page still answers `next` only when a row or a correction follows. They are the dispatch's namespace's only (the
//!   key's and the value's namespace, checked; the meter filter applies), at most [`MAX_CORRECTIONS`] a page;
//!   `corrections_truncated` only when one interval holds more. Each carries its series (meter, bucket, principal),
//!   its delta's `quantity` and its `correction_id` in the SEAM-02 text form `uc_…`.

use std::collections::BTreeMap;

use nv_stx_billing::ledger::{
    LedgerInterval, PRINCIPAL_KIND_ANONYMOUS, PRINCIPAL_KIND_PRINCIPAL, PrincipalRef,
};
use nv_stx_billing::meter::{self, CATALOGUE_V1, MeterOrdinal};
use nv_stx_billing::records::{
    self, IntervalStatus, UsageCorrectionKey, close_reason, gap_reason, interval_state, row_key,
};
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_metadata::key::{AdminScope, KeyBuf, read_header};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::provider_records::{
    OPERATION_RECORDS_READ, RecordRow, RecordsRead, RecordsReadAnswer, hex, unhex,
};
use nv_stx_types::id::{BucketId, GapRecordId, NamespaceId, PrincipalId, ProducerId, TenantId};
use serde::Serialize;

use super::closer::overlaps;
use crate::limits;
use crate::security_profile::{Forwarded, MetadataForward};

/// `GET /v1/tenants/{tenant_id}/billing/usage` (the registry row; the agent's `OP_TENANT_BILLING_USAGE_GET`).
pub const OPERATION: &str = "tenants.billing.usage.get";
/// Most ledger intervals one window spans (ruling 1).
pub const MAX_INTERVALS: u64 = 24;
/// Most IntervalUsage cell reads one page makes, its IntervalStatus read included (ruling 1; P2-6).
pub const MAX_CELL_READS: usize = 64;
/// The page's IntervalStatus reads, taken from [`MAX_CELL_READS`] (the window's ≤ 24 keys fit one read).
const STATUS_READS: usize = 1;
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
/// SEAM-25 §3.24 `0x17` IntervalStatus.
const FAMILY_STATUS: u8 = 0x17;
/// SEAM-25 §3.24 `0x1A` GapRecord.
const FAMILY_GAP: u8 = 0x1A;
/// SEAM-25 §3.24 `0x1B` UsageCorrection (ADMINISTRATIVE; read only, by the exact `namespace ‖ interval` prefix).
const FAMILY_CORRECTION: u8 = 0x1B;
/// (P2-5) Most UsageCorrections one page answers (nv-stx's condition 3: the route's per-page bound).
pub const MAX_CORRECTIONS: usize = 256;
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
    /// (P2-6) The row's interval's state, labels and provisional flag (module docs, "Interval state").
    interval_state: &'static str,
    provisional: bool,
    labels: Vec<Label>,
}

/// One label of an interval (P2-6): an IntervalStatus reason or its development-clock flag.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct Label {
    label: &'static str,
    /// On `gap` and `producer-silent`: the GapRecords of that kind overlapping the interval.
    #[serde(skip_serializing_if = "Option::is_none")]
    count: Option<u64>,
    /// On `gap` and `producer-silent`: false when the namespace holds more GapRecords than a page reads, so `count`
    /// is a lower bound.
    #[serde(skip_serializing_if = "Option::is_none")]
    count_complete: Option<bool>,
}

/// One interval of the window as its 0x17 row states it (P2-6).
#[derive(Clone, Debug, PartialEq, Eq)]
struct IntervalInfo {
    state: &'static str,
    labels: Vec<Label>,
    /// Condition 3: not closed, or labelled development_clock or time-unqualified.
    provisional: bool,
    /// Closed or closed_with_gaps and not development_clock: the closer's cursor has passed it (condition 5).
    production_closed: bool,
}

/// What a GapRecord scan found: the first page's list and, for each interval of the window, how many overlap it.
struct GapScan {
    items: Vec<GapItem>,
    truncated: bool,
    /// `interval_start_ms` -> (gaps of any reason but producer-silent, producer-silent gaps).
    counts: BTreeMap<u64, (u64, u64)>,
    /// Every GapRecord of the namespace was read.
    complete: bool,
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

/// (P2-5) One UsageCorrection of the answer: the closed interval it links to, its series, its delta and its lent ID.
#[derive(Debug, PartialEq, Eq, Serialize)]
struct CorrectionItem {
    /// SEAM-02 text form `uc_…`, never hex (nv-stx's condition 4).
    correction_id: String,
    interval_start_ms: u64,
    meter: &'static str,
    bucket_id: Option<String>,
    principal_kind: &'static str,
    principal_id: Option<String>,
    quantity: String,
}

/// (P2-5) The page's corrections so far and whether any were left out.
#[derive(Debug, Default)]
struct Corrections {
    items: Vec<CorrectionItem>,
    truncated: bool,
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
    /// (P2-6) Module docs, "Answer".
    #[serde(skip_serializing_if = "Option::is_none")]
    watermark_ms: Option<u64>,
    /// (P2-5) Module docs, "Corrections": absent when the page holds none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    corrections: Vec<CorrectionItem>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    corrections_truncated: bool,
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

    /// One IntervalUsage row of `cell`, in its interval `info`.
    fn usage_item(
        &self,
        cell: (u64, MeterOrdinal),
        row: &RecordRow,
        info: &IntervalInfo,
    ) -> Result<UsageItem, Stop> {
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
            interval_state: info.state,
            provisional: info.provisional,
            labels: info.labels.clone(),
        })
    }

    /// (P2-5) The corrections of the production-closed interval `start` (module docs, "Corrections"), at most
    /// [`MAX_CORRECTIONS`]: one `records.read` of 0x1B by the exact `namespace ‖ interval` prefix, never resumed
    /// (storage serves that family to ROUTE by that prefix only), so a `next` means more exist than a page answers.
    fn corrections_of(&self, start: u64, meter: Option<MeterOrdinal>) -> Result<Corrections, Stop> {
        let ns = NamespaceId::from_bytes(self.namespace)
            .map_err(|_| Stop::Code(err::ERR_MALFORMED_MESSAGE))?;
        let prefix = UsageCorrectionKey::prefix(&ns, start);
        let body = RecordsRead {
            family: FAMILY_CORRECTION,
            namespace_id: hex(&self.namespace),
            keys: None,
            prefix: Some(hex(&prefix)),
            after: None,
            limit: u32::try_from(MAX_CORRECTIONS)
                .unwrap_or(MAX_LIMIT)
                .min(MAX_LIMIT),
        };
        let body = serde_json::to_vec(&body).map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
        let r = self.call(OPERATION_RECORDS_READ, body)?;
        let a: RecordsReadAnswer =
            serde_json::from_slice(&r.body).map_err(|_| broken("a records.read answer"))?;
        let mut kept = Vec::new();
        for row in &a.rows {
            if row.absent {
                continue;
            }
            let (item, of) = correction_item(row, &prefix, start)?;
            // the meter filter applies to corrections as to rows
            if meter.is_none_or(|m| m == of) {
                kept.push(item);
            }
        }
        // SEAM-25 INV-BIL-04: (nv-stx's condition 3) never more than the page's bound, and a cut list says so
        let truncated = kept.len() > MAX_CORRECTIONS || a.next.is_some();
        kept.truncate(MAX_CORRECTIONS);
        Ok(Corrections {
            items: kept,
            truncated,
        })
    }

    /// The page's usage rows from `start` and where the next page resumes (module docs, "Usage"), and (P2-5) into
    /// `corr` the corrections of each production-closed interval the walk enters (module docs, "Corrections").
    fn usage(
        &self,
        cells: &[(u64, MeterOrdinal)],
        start: Position,
        limit: u32,
        infos: &BTreeMap<u64, IntervalInfo>,
        corr: &mut Corrections,
        meter: Option<MeterOrdinal>,
    ) -> Result<(Vec<UsageItem>, Option<Position>), Stop> {
        let want = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut items = Vec::new();
        let mut pos = start;
        // P2-6: the page's IntervalStatus read comes out of the same budget; P2-5: so does each correction read
        let mut budget = MAX_CELL_READS - STATUS_READS;
        while budget > 0 {
            let Some(&cell) = cells.get(pos.cell) else {
                return Ok((items, None));
            };
            // P2-5: the walk enters an interval at its first cell, read from the start; one page does, exactly once
            let enters = pos.after.is_none()
                && pos
                    .cell
                    .checked_sub(1)
                    .and_then(|p| cells.get(p))
                    .is_none_or(|p| p.0 != cell.0);
            let correcting = enters && infos.get(&cell.0).is_some_and(|i| i.production_closed);
            if correcting && budget < 2 {
                // not enough reads left for the cell and its interval's corrections: the next page enters it
                break;
            }
            let full = items.len() >= want;
            if correcting {
                budget -= 1;
                let these = self.corrections_of(cell.0, meter)?;
                let held = !these.items.is_empty() || these.truncated;
                let room = MAX_CORRECTIONS.saturating_sub(corr.items.len());
                if held && (full || these.items.len() > room) {
                    // P2-5: a page with no room for the interval's rows or corrections does not enter it; the next
                    // page does, whole (`next` is present: something follows)
                    return Ok((items, Some(pos)));
                }
                corr.items.extend(these.items);
                corr.truncated |= these.truncated;
            }
            budget -= 1;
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
                let info = infos
                    .get(&cell.0)
                    .ok_or_else(|| broken("an interval outside the window"))?;
                items.push(self.usage_item(cell, row, info)?);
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

    /// The namespace's GapRecords overlapping `[from, to)`, at most [`MAX_GAPS`], whether more exist, and (P2-6) how
    /// many of each kind overlap each interval of `starts` (the closer's overlap rule).
    fn gaps(&self, from: u64, to: u64, starts: &[u64], interval: u64) -> Result<GapScan, Stop> {
        let (from, to) = (
            i64::try_from(from).unwrap_or(i64::MAX),
            i64::try_from(to).unwrap_or(i64::MAX),
        );
        let ms = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        let mut scan = GapScan {
            items: Vec::new(),
            truncated: false,
            counts: BTreeMap::new(),
            complete: false,
        };
        let mut after: Option<Vec<u8>> = None;
        for _ in 0..MAX_GAP_READS {
            let a = self.read(FAMILY_GAP, &self.namespace, after.as_deref(), MAX_LIMIT)?;
            for row in &a.rows {
                let (item, g) = self.gap_item(row)?;
                if g.from_ms < to && (g.to_ms == 0 || g.to_ms > from) {
                    if scan.items.len() == MAX_GAPS {
                        scan.truncated = true;
                    } else {
                        scan.items.push(item);
                    }
                }
                for s in starts {
                    if overlaps(&g, ms(*s), ms(s.saturating_add(interval))) {
                        let c = scan.counts.entry(*s).or_default();
                        if g.reason == gap_reason::PRODUCER_SILENT {
                            c.1 += 1;
                        } else {
                            c.0 += 1;
                        }
                    }
                }
            }
            match a.next {
                Some(n) => {
                    after = Some(unhex(&n).ok_or_else(|| broken("a resume key that is not hex"))?);
                }
                None => {
                    scan.complete = true;
                    return Ok(scan);
                }
            }
        }
        // more GapRecords than the reads reach: say so, never claim the list or a count is whole
        scan.truncated = true;
        Ok(scan)
    }

    /// (P2-6) The window's 0x17 IntervalStatus rows, read by key in one `records.read`: an absent row, or one storage
    /// conceals (a key of another namespace answers as absent under ROUTE), is not in the map.
    fn statuses(&self, starts: &[u64]) -> Result<BTreeMap<u64, IntervalStatus>, Stop> {
        let ns = self.namespace;
        let mut by_suffix = BTreeMap::new();
        for s in starts {
            let (header, whole) = self.key(FAMILY_STATUS, |k| {
                k.id(&ns)
                    .map_err(|_| Stop::Code(err::ERR_INTERNAL))?
                    .u64(*s);
                Ok(())
            })?;
            by_suffix.insert(hex(whole.get(header..).unwrap_or_default()), *s);
        }
        let body = RecordsRead {
            family: FAMILY_STATUS,
            namespace_id: hex(&self.namespace),
            keys: Some(by_suffix.keys().cloned().collect()),
            prefix: None,
            after: None,
            limit: u32::try_from(by_suffix.len()).map_err(|_| Stop::Code(err::ERR_INTERNAL))?,
        };
        let body = serde_json::to_vec(&body).map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
        let r = self.call(OPERATION_RECORDS_READ, body)?;
        let a: RecordsReadAnswer =
            serde_json::from_slice(&r.body).map_err(|_| broken("a records.read answer"))?;
        if a.next.is_some() {
            return Err(broken("an IntervalStatus point read cut short"));
        }
        let mut out = BTreeMap::new();
        for row in a.rows {
            let start = *by_suffix
                .get(&row.key)
                .ok_or_else(|| broken("an IntervalStatus row of a key not asked"))?;
            if row.absent {
                continue;
            }
            let body = unhex(&row.value).ok_or_else(|| broken("a value that is not hex"))?;
            let s = records::decode_interval_status(&body)
                .map_err(|_| broken("an IntervalStatus body"))?;
            // SEAM-03 INV-MD-05: the value names its key's namespace; another namespace's row is never served
            if s.namespace_id != self.namespace {
                return Err(broken("an IntervalStatus of another namespace"));
            }
            out.insert(start, s);
        }
        Ok(out)
    }
}

/// (P2-5) One 0x1B row read under `prefix` (the dispatch's namespace and interval `start`) and its meter: its key and
/// value must name each other and that prefix, or the read fails (INV-BIL-04: a row is never skipped, and another
/// namespace's is never answered).
fn correction_item(
    row: &RecordRow,
    prefix: &[u8],
    start: u64,
) -> Result<(CorrectionItem, MeterOrdinal), Stop> {
    let key = unhex(&row.key).ok_or_else(|| broken("a key that is not hex"))?;
    // SEAM-03 INV-MD-05: (nv-stx's condition 2) only the asked namespace ‖ interval
    if !key.starts_with(prefix) {
        return Err(broken("a UsageCorrection outside its prefix"));
    }
    let k = UsageCorrectionKey::from_tuple(&key).map_err(|_| broken("a UsageCorrection key"))?;
    let body = unhex(&row.value).ok_or_else(|| broken("a value that is not hex"))?;
    let c =
        records::decode_usage_correction(&body).map_err(|_| broken("a UsageCorrection body"))?;
    // SEAM-03 INV-MD-05: the value names its key: its namespace, the interval it corrects and its own ID
    if c.key().ok() != Some(k) || k.interval_start_ms != start {
        return Err(broken("a UsageCorrection off its key"));
    }
    let series = row_key(&c.usage_row()).map_err(|_| broken("a UsageCorrection series"))?;
    let (principal_kind, principal_id) = match series.principal {
        PrincipalRef::Principal(p) => ("principal", Some(p.to_text())),
        PrincipalRef::Anonymous => ("anonymous", None),
        PrincipalRef::Deleted(_) => return Err(broken("a UsageCorrection principal")),
    };
    let m =
        meter::by_ordinal(series.meter).ok_or_else(|| broken("a meter outside the catalogue"))?;
    let item = CorrectionItem {
        // (nv-stx's condition 4) the lent ID's SEAM-02 text form, never hex
        correction_id: k.correction_id.to_text(),
        interval_start_ms: start,
        meter: m.id.as_str(),
        bucket_id: series.bucket.map(|b| b.to_text()),
        principal_kind,
        principal_id,
        quantity: c.quantity,
    };
    Ok((item, series.meter))
}

/// SEAM-17 Q9 condition 2: the closed `interval_state` names (an absent row is `open`).
fn state_name(code: u32) -> Option<&'static str> {
    Some(match code {
        interval_state::OPEN => "open",
        interval_state::CLOSING => "closing",
        interval_state::CLOSED => "closed",
        interval_state::CLOSED_WITH_GAPS => "closed_with_gaps",
        _ => return None,
    })
}

/// (P2-6) One interval's state, labels and provisional flag from its 0x17 row (`None`: absent, so open) and the gap
/// `counts` overlapping it, `complete` when every GapRecord was read.
fn interval_info(
    status: Option<&IntervalStatus>,
    counts: (u64, u64),
    complete: bool,
) -> Result<IntervalInfo, Stop> {
    let Some(s) = status else {
        return Ok(IntervalInfo {
            state: "open",
            labels: Vec::new(),
            provisional: true,
            production_closed: false,
        });
    };
    let state = state_name(s.state).ok_or_else(|| broken("an interval state"))?;
    let counted = |label, count| Label {
        label,
        count: Some(count),
        count_complete: Some(complete),
    };
    let plain = |label| Label {
        label,
        count: None,
        count_complete: None,
    };
    let mut labels = Vec::new();
    for r in &s.reasons {
        labels.push(match *r {
            // SEAM-25 INV-BIL-04: a gap-labelled interval always carries its count (Q9 condition 3)
            close_reason::GAP => counted("gap", counts.0),
            close_reason::PRODUCER_SILENT => counted("producer-silent", counts.1),
            close_reason::RECONCILIATION_NOT_RUN => plain("reconciliation-not-run"),
            close_reason::TIME_UNQUALIFIED => plain("time-unqualified"),
            _ => return Err(broken("a close reason")),
        });
    }
    if s.development_clock {
        labels.push(plain("development_clock"));
    }
    let closed = matches!(
        s.state,
        interval_state::CLOSED | interval_state::CLOSED_WITH_GAPS
    );
    // SEAM-25 INV-BIL-33: (Q9 condition 3; nv-stx5 (b)) a development-clock closure, or a closure on unqualified time,
    // is never served as non-provisional
    let provisional =
        !closed || s.development_clock || s.reasons.contains(&close_reason::TIME_UNQUALIFIED);
    Ok(IntervalInfo {
        state,
        labels,
        provisional,
        production_closed: closed && !s.development_clock,
    })
}

/// Q9 condition 4: the view is final only when every interval of the window is; a window of no interval is provisional.
fn view_provisional(infos: &BTreeMap<u64, IntervalInfo>) -> bool {
    infos.is_empty() || infos.values().any(|i| i.provisional)
}

/// Q9 condition 5: the end of the window's leading run of production-closed intervals, from the rows alone (never a
/// clock); `None` when the first interval is not production-closed.
fn watermark(infos: &BTreeMap<u64, IntervalInfo>, interval: u64) -> Option<u64> {
    let mut mark = None;
    for (start, info) in infos {
        if !info.production_closed {
            break;
        }
        mark = Some(start.saturating_add(interval));
    }
    mark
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
    starts_of(q, interval)
        .into_iter()
        .flat_map(|start| meters.iter().map(move |m| (start, *m)))
        .collect()
}

/// The window's interval starts, in order.
fn starts_of(q: &Query, interval: u64) -> Vec<u64> {
    let mut out = Vec::new();
    let mut start = q.from;
    while start < q.to {
        out.push(start);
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
    // P2-6: the window's interval states, then the GapRecords when the list (first page) or a count needs them
    let starts = starts_of(&q, interval_ms);
    let statuses = run.statuses(&starts)?;
    let counting = statuses.values().any(|s| {
        s.reasons
            .iter()
            .any(|r| matches!(*r, close_reason::GAP | close_reason::PRODUCER_SILENT))
    });
    let scan = if q.after.is_none() || counting {
        Some(run.gaps(q.from, q.to, &starts, interval_ms)?)
    } else {
        None
    };
    let mut infos = BTreeMap::new();
    for s in &starts {
        let (counts, complete) = scan.as_ref().map_or(((0, 0), false), |g| {
            (g.counts.get(s).copied().unwrap_or_default(), g.complete)
        });
        infos.insert(*s, interval_info(statuses.get(s), counts, complete)?);
    }
    let mut corr = Corrections::default();
    let (usage, next) = run.usage(&cells, start, q.limit, &infos, &mut corr, q.meter)?;
    // ruling 1: GapRecords on the first page only
    let (gaps, gaps_truncated) = match scan {
        Some(g) if q.after.is_none() => (g.items, g.truncated),
        _ => (Vec::new(), false),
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
        // SEAM-25 INV-BIL-33: (Q9 conditions 4 and 5) final only when every interval of the window is; the watermark
        // comes from the closed rows, never the wall clock
        provisional: view_provisional(&infos),
        usage,
        gaps,
        gaps_truncated,
        next: next.and_then(|p| encode_cursor(&namespace, &q, &cells, &p)),
        watermark_ms: watermark(&infos, interval_ms),
        corrections: corr.items,
        corrections_truncated: corr.truncated,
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
