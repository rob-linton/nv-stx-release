//! S4.20 P4b2: CP-023's usage reconciliation routes (SEAM-25 §3.13, §3.25; INV-BIL-12): `POST
//! /v1/tenants/{tenant_id}/billing/reconciliations` (a synchronous 200), `GET …/reconciliations/{reconciliation_id}`
//! and `POST …/reconciliations/{reconciliation_id}/accept`. They run as the [`super::invoice_route`]s do: a super
//! administrator's rows on the chain `[tenant, namespace]`, every row storage's, every write audited by storage
//! (`bil.reconciliation.created`, `bil.reconciliation.accepted`). No route here writes a usage total.
//!
//! - **Create.** The body is `{namespace_id, interval_start_ms, interval_end_ms}`: `[start, end)` aligned to the ledger
//!   interval, at most [`super::invoice_route::MAX_INTERVALS`] intervals. Every interval of the range must be
//!   production-closed ([`super::intake::correction_allowed`]; else `BIL_INTERVAL_NOT_CLOSED`), and the range must end
//!   at the namespace's newest closed interval: every LevelCarry `0x18` of a reconciled meter is carried through the
//!   range's last interval (else `ERR_FAILED_PREREQUISITE`). Per bucket, the ledger's closing level of
//!   `storage.logical_retained` and `storage.staged` (the carries' levels summed over principals, (S4.20 P5a) plus Σ
//!   `level_delta` of every stored UsageCorrection `0x1B` of the namespace for that bucket and meter linked at or
//!   before the range's last interval, read by a prefix scan of at most [`MAX_CORRECTION_READS`] pages, more is
//!   `ERR_LIMIT_EXCEEDED`: the closer carries without them, so drift already corrected is not proposed again) is
//!   compared with the
//!   mapped ADM committed levels (`0x0001`+`0x0002` and `0x0003`, summed over every escrow shard), which storage
//!   answers through `records.metering_levels` under the `MeteringReconcile` purpose (CP-023 never reads an ADM row).
//!   Each nonzero difference is one proposed correction `(meter, bucket, the last interval's start, δ = adm − ledger)`,
//!   at most [`MAX_RECONCILIATION_PROPOSALS`] (more is `ERR_LIMIT_EXCEEDED`, nothing written). The reconciliation is
//!   written, even with no difference ("no discrepancy"), as a BillingDocument `0x1E` of `doc_kind` 4 keyed `tenant ‖
//!   0x1E ‖ 4 ‖ namespace_id ‖ reconciliation_id` under the one ReconciliationId (0x009A) the agent lent. A proposal is
//!   never a correction row until accepted.
//! - **Get** (200; ETag `"r1"`, `"r2"` once accepted): the reconciliation by key; another tenant's or namespace's, or
//!   none, is the concealed not-found.
//! - **Accept** (200; If-Match `"r1"`, Idempotency-Key). A replay under the same key answers the accepted
//!   reconciliation; a reconciliation already accepted is `ERR_FAILED_PREREQUISITE`; a stale If-Match is
//!   `ERR_REVISION_MISMATCH`. (S4.20 P5a) The create recorded the count and SHA-256 of the `0x1B` rows it folded; the
//!   accept re-reads them, and a mismatch (a correction appended since, so the δ no longer holds) is
//!   `ERR_FAILED_PREREQUISITE`, nothing written. That check is a read before the commit: two accepts racing each other
//!   can both pass it, since storage's accept rule (below) admits no guard row to CAS. More than [`MAX_ACCEPT_CORRECTIONS`] proposals is `ERR_LIMIT_EXCEEDED` with nothing
//!   written. Each proposal's interval is re-read and must still be production-closed. One commit appends each
//!   proposal as one UsageCorrection through the intake's ONE correction writer (source kind 4, the reconciliation's
//!   ID, an anonymous principal, no quantity, `level_delta` δ) under the dispatch's lent UsageCorrectionIds (0x009C),
//!   and inserts the accept marker `tenant ‖ "INV-RA" ‖ reconciliation_id` at 1 (a second accept collides on it).
//!   Storage admits the commit only when its corrections are exactly the stored proposals, one for one.

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_billing::family::LEDGER_INTERVAL_MS;
use nv_stx_billing::ledger::PRINCIPAL_KIND_ANONYMOUS;
use nv_stx_billing::meter;
use nv_stx_billing::records::{
    self, BILLING_DOCUMENT_SCHEMA_ID, BillingDocument, CORRECTION_SOURCE_RECONCILIATION,
    DOC_KIND_RECONCILIATION, MAX_RECONCILIATION_PROPOSALS, ProposedCorrection,
    RECONCILIATION_ACCEPT_MARKER_PREFIX, ReconciliationBody, UsageCorrection,
};
use nv_stx_errors::err;
use nv_stx_metadata::key::{AdminScope, read_header};
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::provider_records::{
    CommitAnswer, MAX_RECORDS_READ, MeteringLevelsAnswer, MeteringLevelsRead,
    OPERATION_METERING_LEVELS, RecordWrite, RecordsRead, WriteKind, hex, unhex,
};
use nv_stx_types::id::{
    IdKind, NamespaceId, ReconciliationId, ReconciliationKind, TenantId, UsageCorrectionKind,
};
use serde::{Deserialize, Serialize};

use super::document_route::{
    caller, concealed, counter_key, counter_write, decode, id16, invalid, kind_byte, malformed,
    read_ms, same_namespace,
};
use super::intake::{NamespaceRun, correction_allowed};
use super::invoice_route::{
    self as inv, FAMILY_SYSTEM, MAX_INTERVALS, Run, Stop, audit_bytes, broken, decimal_ms,
    model_stop, replayed_id,
};
use super::model::invoice::InvoiceError;
use crate::security_profile::MetadataForward;

/// `POST /v1/tenants/{tenant_id}/billing/reconciliations`.
pub const RECONCILIATION_CREATE: &str = "tenants.billing.reconciliations.create";
/// `GET /v1/tenants/{tenant_id}/billing/reconciliations/{reconciliation_id}`.
pub const RECONCILIATION_GET: &str = "tenants.billing.reconciliations.get";
/// `POST /v1/tenants/{tenant_id}/billing/reconciliations/{reconciliation_id}/accept`.
pub const RECONCILIATION_ACCEPT: &str = "tenants.billing.reconciliations.accept";
/// The path parameter (`route-registry.v1.json` `path_params`), carried under the same name in field 6.
pub const PARAM_RECONCILIATION_ID: &str = "reconciliation_id";
/// (The XO's ruling of 24 November 2026) The most UsageCorrectionIds an accept is lent, so the most corrections one
/// accept writes.
pub const MAX_ACCEPT_CORRECTIONS: usize = 16;
/// The most LevelCarry rows one create reads (16 pages of 256).
const MAX_CARRY_READS: usize = 16;
/// (S4.20 P5a) The most UsageCorrection `0x1B` pages one create or accept reads (64 pages of 256: 16,384 rows); a
/// namespace with more is `ERR_LIMIT_EXCEEDED`, never a fold of part of them.
pub const MAX_CORRECTION_READS: usize = 64;
const FAMILY_DOCUMENT: u8 = 0x1E;
const FAMILY_CARRY: u8 = 0x18;
/// (S4.20 P5a) The ADMINISTRATIVE UsageCorrection (keyed `namespace_id ‖ interval_start_ms ‖ correction_id`).
const FAMILY_CORRECTION: u8 = 0x1B;
/// (S4.20 P5a) The domain tag of [`Fold::digest`].
const FOLD_DIGEST_TAG: &[u8] = b"nv-stx/bil/reconciliation-fold/v1\0";
/// The two reconciled meters (SEAM-25 §3.13: `storage.versions` has no ADM counter).
const LOGICAL_RETAINED: &str = "storage.logical_retained";
const STAGED: &str = "storage.staged";

/// Whether `operation` is one of the reconciliation routes.
#[must_use]
pub fn serves(operation: &str) -> bool {
    matches!(
        operation,
        RECONCILIATION_CREATE | RECONCILIATION_GET | RECONCILIATION_ACCEPT
    )
}

/// The route's answer for `request` over `forward` (module docs).
#[must_use]
pub fn route(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    inv::respond(request, answer(request, forward))
}

fn answer(
    request: &DispatchRequest,
    forward: &dyn MetadataForward,
) -> Result<DispatchResponse, Stop> {
    let run = inv::run_of(request, forward)?;
    match request.operation.as_str() {
        RECONCILIATION_CREATE => create(&run),
        RECONCILIATION_GET => get(&run),
        RECONCILIATION_ACCEPT => accept(&run),
        _ => Err(Stop::Code(err::ERR_FEATURE_PLANNED)),
    }
}

fn ordinal(id: &str) -> Result<u16, Stop> {
    meter::by_id(id)
        .map(|r| r.ordinal.0)
        .ok_or(Stop::Code(err::ERR_INTERNAL))
}

// ---- reads --------------------------------------------------------------------------------------------------------

/// The namespace's reconciliation `id`, by key (`4 ‖ namespace_id ‖ id`); `None` when there is none.
fn reconciliation(run: &Run<'_>, id: &[u8; 16]) -> Result<Option<BillingDocument>, Stop> {
    let k = kind_byte(DOC_KIND_RECONCILIATION)?;
    let ns = run.namespace;
    let (header, whole) = run.key(AdminScope::Tenant(run.tenant), FAMILY_DOCUMENT, |b| {
        b.u8(k)
            .id(&ns)
            .and_then(|b| b.id(id))
            .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
        Ok(())
    })?;
    let a = run.read_keys(
        FAMILY_DOCUMENT,
        vec![hex(whole.get(header..).unwrap_or_default())],
    )?;
    let Some(row) = a.rows.into_iter().find(|r| !r.absent) else {
        return Ok(None);
    };
    let d = decode(&row.value)?;
    // SEAM-03 INV-MD-05: ownership in key and value
    if d.doc_kind != DOC_KIND_RECONCILIATION
        || d.namespace_id.as_slice() != ns.as_slice()
        || d.doc_id.as_slice() != id.as_slice()
        || d.tenant_id != run.tenant
        || d.reconciliation.is_none()
    {
        return Err(broken("a BillingDocument of another key"));
    }
    Ok(Some(d))
}

/// The accept marker of `id`: `tenant ‖ "INV-RA" ‖ id`.
fn marker(run: &Run<'_>, id: &[u8; 16]) -> Vec<u8> {
    [
        &run.tenant[..],
        RECONCILIATION_ACCEPT_MARKER_PREFIX.as_bytes(),
        &id[..],
    ]
    .concat()
}

/// Whether reconciliation `id` was accepted (its marker is stored).
fn accepted(run: &Run<'_>, id: &[u8; 16]) -> Result<bool, Stop> {
    let (header, whole) = counter_key(run, &marker(run, id))?;
    let a = run.read_keys(
        FAMILY_SYSTEM,
        vec![hex(whole.get(header..).unwrap_or_default())],
    )?;
    Ok(a.rows.iter().any(|r| !r.absent))
}

/// The ledger's closing levels per `(bucket, meter ordinal)` of the two reconciled meters: every LevelCarry of the
/// namespace summed over principals, each carried through `last` (module docs, "Create").
fn ledger_levels(
    run: &Run<'_>,
    meters: &[u16; 2],
    last: u64,
) -> Result<BTreeMap<([u8; 16], u16), i64>, Stop> {
    let (_, header) = run.key(AdminScope::Tenant(run.tenant), FAMILY_CARRY, |_| Ok(()))?;
    let mut out: BTreeMap<([u8; 16], u16), i64> = BTreeMap::new();
    let mut after: Option<Vec<u8>> = None;
    for _ in 0..MAX_CARRY_READS {
        let a = run.read_prefix(FAMILY_CARRY, &run.namespace, after.as_deref())?;
        for row in &a.rows {
            let bad = |_| broken("a LevelCarry key");
            let mut full = header.clone();
            full.extend_from_slice(
                &unhex(&row.key).ok_or_else(|| broken("a key that is not hex"))?,
            );
            let (_, mut r) = read_header(&full).map_err(bad)?;
            if r.id().map_err(bad)? != run.namespace {
                return Err(broken("a LevelCarry of another namespace"));
            }
            let bucket = r.id_or_zero().map_err(bad)?;
            let _principal = r.id_or_zero().map_err(bad)?;
            let m = r.u16().map_err(bad)?;
            r.finish().map_err(bad)?;
            let body = unhex(&row.value).ok_or_else(|| broken("a value that is not hex"))?;
            let c = records::decode_level_carry(&body).map_err(|_| broken("a LevelCarry body"))?;
            // SEAM-03 INV-MD-05: the value names its key's namespace
            if c.namespace_id != run.namespace {
                return Err(broken("a LevelCarry of another namespace"));
            }
            let Some(bucket) = bucket.filter(|_| meters.contains(&m)) else {
                continue;
            };
            // the closer carries every carry through each closed interval: one not at the range's last interval
            // means the range does not end at the namespace's newest closed interval
            if c.through_interval_start_ms != last {
                return Err(Stop::Code(err::ERR_FAILED_PREREQUISITE));
            }
            let e = out.entry((bucket, m)).or_insert(0);
            *e = e
                .checked_add(c.level)
                .ok_or(Stop::Code(err::ERR_LIMIT_EXCEEDED))?;
        }
        match a.next {
            Some(n) => {
                after = Some(unhex(&n).ok_or_else(|| broken("a resume key that is not hex"))?)
            }
            None => return Ok(out),
        }
    }
    Err(Stop::Code(err::ERR_LIMIT_EXCEEDED))
}

/// (S4.20 P5a) What a reconciliation folded of the namespace's stored UsageCorrections (module docs, "Create").
struct Fold {
    /// Σ `level_delta` per `(bucket, meter ordinal)` of the reconciled meters, over corrections linked at or before
    /// the range's last interval.
    levels: BTreeMap<([u8; 16], u16), i64>,
    /// Every `0x1B` row of the namespace read.
    count: u64,
    /// SHA-256 of [`FOLD_DIGEST_TAG`] ‖ each row's `interval_start_ms` (big-endian) ‖ `correction_id`, in key order.
    digest: Vec<u8>,
}

/// (S4.20 P5a) Every UsageCorrection `0x1B` of the namespace, by a bounded prefix scan (at most
/// [`MAX_CORRECTION_READS`] pages; more is `ERR_LIMIT_EXCEEDED`, never a partial fold), folded per `(bucket, meter)` of
/// `meters` through `last` (module docs, "Create").
fn corrections(run: &Run<'_>, meters: &[u16; 2], last: u64) -> Result<Fold, Stop> {
    // a read only: the one 0x1B key builder and write path stay the intake's (`correction_key`, `correction_write`)
    let mut read = RecordsRead {
        family: FAMILY_CORRECTION,
        namespace_id: hex(&run.namespace),
        keys: None,
        prefix: Some(hex(&run.namespace)),
        after: None,
        limit: MAX_RECORDS_READ,
    };
    // the family header, to decode the answered key suffixes
    let (_, header) = run.key(AdminScope::Tenant(run.tenant), read.family, |_| Ok(()))?;
    let mut fold = Fold {
        levels: BTreeMap::new(),
        count: 0,
        digest: Vec::new(),
    };
    let mut hash = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    hash.update(FOLD_DIGEST_TAG);
    for _ in 0..MAX_CORRECTION_READS {
        let a = run.read(&read)?;
        for row in &a.rows {
            let bad = |_| broken("a UsageCorrection key");
            let mut full = header.clone();
            full.extend_from_slice(
                &unhex(&row.key).ok_or_else(|| broken("a key that is not hex"))?,
            );
            let (_, mut r) = read_header(&full).map_err(bad)?;
            if r.id().map_err(bad)? != run.namespace {
                return Err(broken("a UsageCorrection of another namespace"));
            }
            let interval = r.u64().map_err(bad)?;
            let id = r.id().map_err(bad)?;
            r.finish().map_err(bad)?;
            let body = unhex(&row.value).ok_or_else(|| broken("a value that is not hex"))?;
            let c = records::decode_usage_correction(&body)
                .map_err(|_| broken("a UsageCorrection body"))?;
            // SEAM-03 INV-MD-05: the value names its whole key (nv-stx5's Q4)
            if c.namespace_id.as_slice() != run.namespace.as_slice()
                || c.interval_start_ms != interval
                || c.correction_id.as_slice() != id.as_slice()
            {
                return Err(broken("a UsageCorrection of another key"));
            }
            fold.count = fold
                .count
                .checked_add(1)
                .ok_or(Stop::Code(err::ERR_LIMIT_EXCEEDED))?;
            hash.update(&interval.to_be_bytes());
            hash.update(&id);
            let m = u16::try_from(c.meter_ordinal).ok();
            let bucket = <[u8; 16]>::try_from(c.bucket_id.as_slice()).ok();
            let (Some(m), Some(bucket)) = (m, bucket) else {
                continue;
            };
            // SEAM-25 INV-BIL-12: (XO M2 of #4107) an accepted correction is part of the ledger's level from its
            // interval on (§3.12.3: the closer carries without it), so drift it already corrected is never proposed
            // again
            if meters.contains(&m) && interval <= last && c.level_delta != 0 {
                let e = fold.levels.entry((bucket, m)).or_insert(0);
                *e = e
                    .checked_add(c.level_delta)
                    .ok_or(Stop::Code(err::ERR_LIMIT_EXCEEDED))?;
            }
        }
        match a.next {
            Some(n) => read.after = Some(n),
            None => {
                fold.digest = hash.finish().as_ref().to_vec();
                return Ok(fold);
            }
        }
    }
    tracing::warn!(
        provider = "cp-023",
        pages = MAX_CORRECTION_READS,
        "reconciliation route: more usage corrections than one reconciliation reads; refused, nothing written"
    );
    Err(Stop::Code(err::ERR_LIMIT_EXCEEDED))
}

/// SEAM-25 §3.13: the mapped ADM committed levels per `(bucket, meter ordinal)`, storage's sums (module docs).
fn adm_levels(run: &Run<'_>, meters: &[u16; 2]) -> Result<BTreeMap<([u8; 16], u16), i64>, Stop> {
    let body =
        serde_json::to_vec(&MeteringLevelsRead {}).map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
    let a = run.call(OPERATION_METERING_LEVELS, body)?;
    let levels: MeteringLevelsAnswer =
        serde_json::from_slice(&a.body).map_err(|_| broken("a metering levels answer"))?;
    let mut out = BTreeMap::new();
    for b in levels.buckets {
        let id = unhex(&b.bucket_id)
            .and_then(|v| <[u8; 16]>::try_from(v.as_slice()).ok())
            .ok_or_else(|| broken("a metering levels bucket"))?;
        out.insert((id, meters[0]), b.logical_retained);
        out.insert((id, meters[1]), b.staged);
    }
    Ok(out)
}

// ---- the view -----------------------------------------------------------------------------------------------------

/// `BillingReconciliationView` (components.v1.json).
#[derive(Debug, Serialize)]
struct View {
    reconciliation_id: String,
    tenant_id: String,
    namespace_id: String,
    interval_start_ms: String,
    interval_end_ms: String,
    buckets_compared: String,
    discrepancy: bool,
    proposals: Vec<ProposalView>,
    accepted: bool,
    created_at_ms: String,
}

#[derive(Debug, Serialize)]
struct ProposalView {
    meter: &'static str,
    bucket_id: String,
    interval_start_ms: String,
    delta: String,
    ledger_level: String,
    adm_level: String,
}

fn answered(
    d: &BillingDocument,
    accepted: bool,
    status: u32,
    audit_ref: Vec<u8>,
) -> Result<DispatchResponse, Stop> {
    let text = |r: Result<String, nv_stx_types::DomainError>| {
        r.map_err(|_| broken("an ID of the reconciliation"))
    };
    let r = d
        .reconciliation
        .as_ref()
        .ok_or_else(|| broken("a BillingDocument of no kind"))?;
    let proposals = r
        .proposals
        .iter()
        .map(|p| {
            let m = u16::try_from(p.meter_ordinal)
                .ok()
                .and_then(|o| meter::by_ordinal(meter::MeterOrdinal(o)))
                .ok_or_else(|| broken("a proposal's meter"))?;
            Ok(ProposalView {
                meter: m.id.as_str(),
                bucket_id: text(
                    nv_stx_types::id::BucketId::from_bytes(id16(&p.bucket_id)?)
                        .map(|i| i.to_text()),
                )?,
                interval_start_ms: p.interval_start_ms.to_string(),
                delta: p.delta.to_string(),
                ledger_level: p.ledger_level.to_string(),
                adm_level: p.adm_level.to_string(),
            })
        })
        .collect::<Result<Vec<_>, Stop>>()?;
    let body = serde_json::to_vec(&View {
        reconciliation_id: text(
            ReconciliationId::from_bytes(id16(&d.doc_id)?).map(|i| i.to_text()),
        )?,
        tenant_id: text(TenantId::from_bytes(id16(&d.tenant_id)?).map(|i| i.to_text()))?,
        namespace_id: text(NamespaceId::from_bytes(id16(&d.namespace_id)?).map(|i| i.to_text()))?,
        interval_start_ms: r.interval_start_ms.to_string(),
        interval_end_ms: r.interval_end_ms.to_string(),
        buckets_compared: r.buckets_compared.to_string(),
        discrepancy: !proposals.is_empty(),
        proposals,
        accepted,
        created_at_ms: r.created_at_ms.to_string(),
    })
    .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
    Ok(DispatchResponse {
        status,
        body,
        etag_revision: Some(if accepted { 2 } else { 1 }),
        audit_ref,
    })
}

// ---- the create ---------------------------------------------------------------------------------------------------

/// `BillingReconciliationCreate` (components.v1.json).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    namespace_id: String,
    interval_start_ms: String,
    interval_end_ms: String,
}

/// The `0x1E` insert of reconciliation `d` (`4 ‖ namespace_id ‖ reconciliation_id`).
fn document_write(run: &Run<'_>, d: &BillingDocument) -> Result<RecordWrite, Stop> {
    let body = records::encode_billing_document(d).map_err(|e| {
        tracing::error!(
            reason = e.0,
            "cp-023: reconciliation route: a reconciliation its own check refuses"
        );
        Stop::Code(err::ERR_INTERNAL)
    })?;
    let k = kind_byte(d.doc_kind)?;
    let ns = run.namespace;
    let id = id16(&d.doc_id)?;
    let (_, key) = run.key(AdminScope::Tenant(run.tenant), FAMILY_DOCUMENT, |b| {
        b.u8(k)
            .id(&ns)
            .and_then(|b| b.id(&id))
            .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
        Ok(())
    })?;
    inv::write(
        &key,
        BILLING_DOCUMENT_SCHEMA_ID,
        &body,
        WriteKind::Insert,
        None,
    )
}

/// The reconciliation a commit answer names as replayed, read back, or `None`.
fn replayed(run: &Run<'_>, a: &CommitAnswer) -> Result<Option<BillingDocument>, Stop> {
    match replayed_id(a)? {
        None => Ok(None),
        Some(first) => reconciliation(run, &first)?
            .map(Some)
            .ok_or_else(|| broken("a replayed reconciliation not found")),
    }
}

/// Every interval start of `[t0, t1)`, each production-closed (module docs), with its stored status row.
fn closed_starts(
    run: &Run<'_>,
    starts: &[i64],
) -> Result<Vec<(i64, records::IntervalStatus)>, Stop> {
    let mut out = Vec::with_capacity(starts.len());
    for (s, row) in run.statuses(starts)? {
        let st = row.map(|(st, _)| st);
        // SEAM-25 INV-BIL-32: a correction links to a production-closed interval only
        if !correction_allowed(st.as_ref()) {
            return Err(model_stop(InvoiceError::IntervalNotClosed));
        }
        out.push((s, st.ok_or_else(|| broken("an absent closed interval"))?));
    }
    Ok(out)
}

fn create(run: &Run<'_>) -> Result<DispatchResponse, Stop> {
    let b: CreateBody = serde_json::from_slice(&run.request.body).map_err(|_| malformed())?;
    same_namespace(run, &b.namespace_id)?;
    let (t0, t1) = (
        decimal_ms(&b.interval_start_ms).ok_or_else(invalid)?,
        decimal_ms(&b.interval_end_ms).ok_or_else(invalid)?,
    );
    let aligned = |t: i64| t.rem_euclid(LEDGER_INTERVAL_MS) == 0;
    if !(t0 < t1 && aligned(t0) && aligned(t1) && (t1 - t0) / LEDGER_INTERVAL_MS <= MAX_INTERVALS) {
        return Err(invalid());
    }
    let (actor, key) = caller(run.request)?;
    // SEAM-02 INV-DM-32: the one ReconciliationId the agent's kernel lent this dispatch; CP-023 never mints
    let id = run
        .request
        .lent_one(u32::from(<ReconciliationKind as IdKind>::KIND_CODE))
        .ok_or_else(|| {
            tracing::error!(
                "cp-023: reconciliation route: the dispatch lent no ReconciliationId; refused"
            );
            Stop::Code(err::ERR_INTERNAL)
        })?;
    let probe = run.commit(Vec::new())?;
    if let Some(d) = replayed(run, &probe)? {
        let acc = accepted(run, &id16(&d.doc_id)?)?;
        return answered(&d, acc, 200, audit_bytes(&probe)?);
    }
    let starts: Vec<i64> = (0..(t1 - t0) / LEDGER_INTERVAL_MS)
        .map(|i| t0 + i * LEDGER_INTERVAL_MS)
        .collect();
    closed_starts(run, &starts)?;
    let last = u64::try_from(t1 - LEDGER_INTERVAL_MS).map_err(|_| invalid())?;
    let meters = [ordinal(LOGICAL_RETAINED)?, ordinal(STAGED)?];
    let mut ledger = ledger_levels(run, &meters, last)?;
    let fold = corrections(run, &meters, last)?;
    for (k, d) in &fold.levels {
        let e = ledger.entry(*k).or_insert(0);
        *e = e
            .checked_add(*d)
            .ok_or(Stop::Code(err::ERR_LIMIT_EXCEEDED))?;
    }
    let adm = adm_levels(run, &meters)?;
    let buckets: BTreeSet<[u8; 16]> = ledger.keys().chain(adm.keys()).map(|(b, _)| *b).collect();
    let mut proposals = Vec::new();
    for bucket in &buckets {
        for m in &meters {
            let l = ledger.get(&(*bucket, *m)).copied().unwrap_or(0);
            let a = adm.get(&(*bucket, *m)).copied().unwrap_or(0);
            let delta = a
                .checked_sub(l)
                .ok_or(Stop::Code(err::ERR_LIMIT_EXCEEDED))?;
            if delta != 0 {
                proposals.push(ProposedCorrection {
                    meter_ordinal: u32::from(*m),
                    bucket_id: bucket.to_vec(),
                    interval_start_ms: last,
                    delta,
                    ledger_level: l,
                    adm_level: a,
                });
            }
        }
    }
    if proposals.len() > MAX_RECONCILIATION_PROPOSALS {
        tracing::warn!(
            provider = "cp-023",
            proposals = proposals.len(),
            "reconciliation route: more differences than one reconciliation holds; refused, nothing written"
        );
        return Err(Stop::Code(err::ERR_LIMIT_EXCEEDED));
    }
    // storage's trusted time of a read (the marker's point read: absent for a new reconciliation)
    let (header, whole) = counter_key(run, &marker(run, &id))?;
    let t = run.read_keys(
        FAMILY_SYSTEM,
        vec![hex(whole.get(header..).unwrap_or_default())],
    )?;
    let now_ms = read_ms(t.read_time.as_ref())?;
    let d = BillingDocument {
        doc_kind: DOC_KIND_RECONCILIATION,
        tenant_id: run.tenant.to_vec(),
        doc_id: id.to_vec(),
        namespace_id: run.namespace.to_vec(),
        actor,
        idempotency_key: key,
        reconciliation: Some(ReconciliationBody {
            interval_start_ms: u64::try_from(t0).map_err(|_| invalid())?,
            interval_end_ms: u64::try_from(t1).map_err(|_| invalid())?,
            buckets_compared: u32::try_from(buckets.len()).map_err(|_| invalid())?,
            proposals,
            created_at_ms: now_ms,
            corrections_folded: fold.count,
            corrections_digest: fold.digest,
        }),
        ..BillingDocument::default()
    };
    let a = run.commit(vec![document_write(run, &d)?])?;
    let audit_ref = audit_bytes(&a)?;
    let d = replayed(run, &a)?.unwrap_or(d);
    tracing::info!(
        provider = "cp-023",
        buckets = buckets.len(),
        proposals = d.reconciliation.as_ref().map_or(0, |r| r.proposals.len()),
        "reconciliation route: reconciliation created"
    );
    answered(&d, false, 200, audit_ref)
}

// ---- the get and the accept ---------------------------------------------------------------------------------------

/// The path's ReconciliationId (field 6): one that does not parse is the concealed not-found.
fn reconciliation_param(request: &DispatchRequest) -> Result<[u8; 16], Stop> {
    match request.path_params.as_slice() {
        [p] if p.name == PARAM_RECONCILIATION_ID => ReconciliationId::parse_text(&p.value)
            .map(|i| *i.as_bytes())
            .map_err(|_| concealed()),
        _ => Err(malformed()),
    }
}

fn get(run: &Run<'_>) -> Result<DispatchResponse, Stop> {
    let id = reconciliation_param(run.request)?;
    // SEAM-25 INV-BIL-17: another tenant's or namespace's reconciliation, or none, behaves as not found
    let d = reconciliation(run, &id)?.ok_or_else(concealed)?;
    answered(&d, accepted(run, &id)?, 200, Vec::new())
}

/// The accept body: exactly `{}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptBody {}

/// The UsageCorrection of proposal `p` (the `seq`-th) under the lent `cid`, of the stored closed interval `st`.
fn correction(
    run: &Run<'_>,
    rid: &[u8; 16],
    p: &ProposedCorrection,
    seq: u64,
    cid: &[u8; 16],
    st: &records::IntervalStatus,
) -> UsageCorrection {
    UsageCorrection {
        namespace_id: run.namespace.to_vec(),
        interval_start_ms: p.interval_start_ms,
        correction_id: cid.to_vec(),
        meter_ordinal: p.meter_ordinal,
        bucket_id: p.bucket_id.clone(),
        principal_kind: PRINCIPAL_KIND_ANONYMOUS,
        principal_id: Vec::new(),
        quantity: "0".into(),
        level_delta: p.delta,
        source_cursor_kind: CORRECTION_SOURCE_RECONCILIATION,
        producer_id: Vec::new(),
        boot_epoch: 0,
        seq,
        partition: 0,
        development_interval: st.development_interval,
        reconciliation_id: rid.to_vec(),
    }
}

fn accept(run: &Run<'_>) -> Result<DispatchResponse, Stop> {
    let _: AcceptBody = serde_json::from_slice(&run.request.body).map_err(|_| malformed())?;
    let id = reconciliation_param(run.request)?;
    let if_match = run
        .request
        .if_match
        .ok_or(Stop::Code(err::ERR_PRECONDITION_REQUIRED))?;
    caller(run.request)?;
    // SEAM-02 INV-DM-32: the UsageCorrectionIds the agent's kernel lent this dispatch (at most 16); CP-023 never mints
    let lent: Vec<[u8; 16]> = run
        .request
        .lent_ids
        .iter()
        .filter(|l| l.kind == u32::from(<UsageCorrectionKind as IdKind>::KIND_CODE))
        .flat_map(|l| l.ids.iter())
        .filter_map(|i| <[u8; 16]>::try_from(i.as_slice()).ok())
        .take(MAX_ACCEPT_CORRECTIONS)
        .collect();
    let probe = run.commit(Vec::new())?;
    if let Some(d) = replayed(run, &probe)? {
        if d.doc_id.as_slice() == id.as_slice() {
            return answered(&d, true, 200, audit_bytes(&probe)?);
        }
        return Err(broken("a replayed reconciliation of another ID"));
    }
    let d = reconciliation(run, &id)?.ok_or_else(concealed)?;
    // SEAM-25 INV-BIL-12: a reconciliation is accepted once
    if accepted(run, &id)? {
        return Err(Stop::Code(err::ERR_FAILED_PREREQUISITE));
    }
    if if_match != 1 {
        return Err(model_stop(InvoiceError::RevisionConflict));
    }
    let r = d
        .reconciliation
        .as_ref()
        .ok_or_else(|| broken("a BillingDocument of no kind"))?;
    // SEAM-25 INV-BIL-12: (XO M2 of #4107) a proposal's δ holds only against the corrections its create folded: a
    // correction appended since (another reconciliation's accept, or the intake's) makes it stale, refused with nothing
    // written; a P4b2 body recorded no fold and is refused alike (fail closed). The count and the digest cover every
    // 0x1B row of the namespace (corrections are insert-only, so an append always changes both). A concurrent accept
    // between this read and the commit is not caught here: storage's accept rule admits no guard row (module docs).
    let last = u64::try_from(
        i64::try_from(r.interval_end_ms)
            .map_err(|_| broken("a reconciliation range"))?
            .checked_sub(LEDGER_INTERVAL_MS)
            .ok_or_else(|| broken("a reconciliation range"))?,
    )
    .map_err(|_| broken("a reconciliation range"))?;
    let meters = [ordinal(LOGICAL_RETAINED)?, ordinal(STAGED)?];
    let now = corrections(run, &meters, last)?;
    if r.corrections_digest.is_empty()
        || now.count != r.corrections_folded
        || now.digest != r.corrections_digest
    {
        tracing::warn!(
            provider = "cp-023",
            folded = r.corrections_folded,
            stored = now.count,
            "reconciliation route: corrections were appended since the reconciliation was created; its proposals are stale, refused, nothing written"
        );
        return Err(Stop::Code(err::ERR_FAILED_PREREQUISITE));
    }
    // the XO's bound: one accept writes at most 16 corrections; more is refused with nothing written
    if r.proposals.len() > MAX_ACCEPT_CORRECTIONS {
        tracing::warn!(
            provider = "cp-023",
            proposals = r.proposals.len(),
            "reconciliation route: more proposals than one accept writes; refused, nothing written"
        );
        return Err(Stop::Code(err::ERR_LIMIT_EXCEEDED));
    }
    if lent.len() < r.proposals.len() {
        tracing::error!(
            lent = lent.len(),
            "cp-023: reconciliation route: fewer lent UsageCorrectionIds than proposals; refused"
        );
        return Err(Stop::Code(err::ERR_INTERNAL));
    }
    // SEAM-25 INV-BIL-32: each proposal's interval re-read: still production-closed
    let starts: Vec<i64> = r
        .proposals
        .iter()
        .map(|p| i64::try_from(p.interval_start_ms).map_err(|_| broken("a proposal interval")))
        .collect::<Result<BTreeSet<_>, Stop>>()?
        .into_iter()
        .collect();
    let closed: BTreeMap<i64, records::IntervalStatus> =
        closed_starts(run, &starts)?.into_iter().collect();
    let mut rows = Vec::with_capacity(r.proposals.len());
    for (i, (p, cid)) in r.proposals.iter().zip(&lent).enumerate() {
        let at = i64::try_from(p.interval_start_ms).map_err(|_| broken("a proposal interval"))?;
        let st = closed
            .get(&at)
            .ok_or_else(|| broken("a proposal interval not read"))?;
        let seq = u64::try_from(i).map_err(|_| broken("a proposal index"))? + 1;
        rows.push(correction(run, &id, p, seq, cid, st));
    }
    // SEAM-25 INV-BIL-32: the corrections through the intake's ONE writer path
    let writer = NamespaceRun::for_route(run.request, run.forward, run.tenant, run.namespace);
    let mut writes = writer
        .correction_inserts(&rows)
        .map_err(|_| broken("a usage correction its own check refuses"))?;
    writes.push(counter_write(run, &marker(run, &id), 1, None)?);
    let a = run.commit(writes)?;
    tracing::info!(
        provider = "cp-023",
        corrections = rows.len(),
        "reconciliation route: reconciliation accepted"
    );
    answered(&d, true, 200, audit_bytes(&a)?)
}
