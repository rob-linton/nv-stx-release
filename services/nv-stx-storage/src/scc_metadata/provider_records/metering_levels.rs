//! (S4.20 P4b2; SEAM-25 §3.13, SEAM-03 §3.3 `MeteringReconcile`, CT-MD-61) `records.metering_levels`: CP-023's
//! reconciliation create reads its namespace's mapped ADM committed levels per bucket. The smallest path to the
//! existing `MeteringReconcile` purpose (9): storage, not CP-023, reads the UsageCounterShard `0x61` rows and answers
//! only per-bucket sums, so CP-023 never sees an ADM row.
//!
//! - **Who.** A CP-023 ROUTE caller (never the tick), inside the `tenants.billing.reconciliations.create` dispatch only
//!   (the outer route operation the agent's relay named, never the provider's bytes); its tenant-homed principal acts
//!   in its own tenant only. Anything else is refused (concealed) before any grant.
//! - **Scope.** The kernel's purpose-50 grant for this dispatch's namespace (the same mint `records.read` takes),
//!   consumed into a `MeteringReconcile` scope ([`MetadataScope::for_metering_reconcile_read`]): the gate admits a
//!   range read of `0x61`/`0x63` of that one namespace and nothing else, no write.
//! - **Sum.** Every bucket shard (`scope_kind` 0x04) of the namespace, at most [`MAX_SHARD_PAGES`] scans of
//!   `MAX_SCAN_READ` rows: `logical_retained` = Σ `committed` of dimensions `0x0001` + `0x0002`, `staged` = Σ of
//!   `0x0003` (SEAM-25 §3.13 mapping; `storage.versions` has no ADM counter). More shards, more than
//!   [`MAX_METERING_LEVEL_BUCKETS`] buckets or an overflow is `ERR_LIMIT_EXCEEDED`, never a partial answer.

use std::collections::BTreeMap;
use std::io;

use nv_stx_metadata::authority::{
    GuardedTxn, MAX_SCAN_READ, MetadataAuthority, MetadataScope, QuotaScope, ScopedRange, TxnMode,
    TxnOptions,
};
use nv_stx_metadata::records::quota::UsageCounterShard;
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::provider_records::{
    BucketLevelsRow, MAX_METERING_LEVEL_BUCKETS, MeteringLevelsAnswer, MeteringLevelsRead,
    OPERATION_METERING_LEVELS, OPERATION_METERING_LEVELS_ROUTE, hex,
};
use nv_stx_mgmt_api::scc::Origin;

use super::{
    Caller, Failure, ProviderOpsDeps, Refusal, caller_of, conceal, mint_refused, ok_json,
    origin_ref, problem, refuse_caller, route_tenant_ok, target,
};

/// The operation (`records.metering_levels`).
pub(crate) const OP_METERING_LEVELS: &str = OPERATION_METERING_LEVELS;
/// Most `0x61` scans one answer takes (`MAX_SCAN_READ` rows each).
pub(crate) const MAX_SHARD_PAGES: usize = 64;
/// SEAM-21 §3.4 `logical_live_bytes` (ADM `0x0001`). (S4.20 P5a, nv-stx8) The three codes are pinned to
/// `schemas/records/adm/dimensions.v1.toml` by name by `tests_p4b2::s420p5a_the_level_dimensions_are_the_registrys`.
pub(crate) const DIM_LIVE: u16 = 0x0001;
/// SEAM-21 §3.4 `logical_retained_bytes` (ADM `0x0002`).
pub(crate) const DIM_RETAINED: u16 = 0x0002;
/// SEAM-21 §3.4 `logical_staged_bytes` (ADM `0x0003`).
pub(crate) const DIM_STAGED: u16 = 0x0003;

/// `records.metering_levels` (module docs), over `deps`, inside the route `route` (the relay's), at the kernel clock
/// reading `clock`.
pub(crate) fn answer_metering_levels<D: ProviderOpsDeps>(
    deps: &D,
    origin: &Origin,
    route: Option<&str>,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> DispatchResponse {
    let op = OP_METERING_LEVELS;
    let (provider, ns) = match target(origin, request) {
        Ok(t) => t,
        Err(r) => return refuse_caller(op, "", Caller::Route, r, id),
    };
    // SEAM-03 INV-MD-02: CP-023's reconciliation create only: a ROUTE caller inside that dispatch, never the tick
    if provider != super::super::CP_023
        || caller_of(request) != Some(Caller::Route)
        || route != Some(OPERATION_METERING_LEVELS_ROUTE)
    {
        return refuse_caller(op, provider, Caller::Route, Refusal::Caller, id);
    }
    if let Err(r) = route_tenant_ok(request, &ns) {
        return refuse_caller(op, provider, Caller::Route, r, id);
    }
    if serde_json::from_slice::<MeteringLevelsRead>(&request.body).is_err() {
        return refuse_caller(op, provider, Caller::Route, Refusal::Shape, id);
    }
    let deadline = match super::super::deadline_of(request.deadline_unix_ms, clock) {
        Ok(d) => d,
        Err(code) => return problem(code, id),
    };
    let live = match deps.live(ns) {
        Ok(l) => l,
        Err(code) => return problem(code, id),
    };
    // SEAM-03 INV-MD-02: the kernel's grant for this dispatch's namespace, consumed into purpose 9 (CT-MD-61)
    let grant = match nv_stx_kernel::authority::mint_provider_owned_read_grant(
        &live,
        deps.local(),
        origin_ref(origin),
        ns,
        deadline,
    ) {
        Ok(g) => g,
        Err(e) => return mint_refused(op, provider, &e, id),
    };
    let scope = MetadataScope::for_metering_reconcile_read(grant);
    match deps.block_on(levels(deps.authority(), &scope)) {
        Ok(a) => {
            tracing::info!(
                operation = op,
                provider,
                buckets = a.buckets.len(),
                "provider records: metering levels answered"
            );
            ok_json(&a, id)
        }
        Err(Failure::Refused(r)) => refuse_caller(op, provider, Caller::Route, r, id),
        Err(Failure::Store(e)) => {
            let code = conceal(Caller::Route, e.code());
            tracing::warn!(operation = op, provider, code = %code, "provider records: the store refused");
            problem(code, id)
        }
    }
}

/// (S4.20 P5a, nv-stx5 L3) The levels read's transaction: optimistic and read-only (no mutation, no write bytes), so it
/// takes no lock and buffers nothing; it is rolled back, never committed.
fn read_only(scope: &MetadataScope) -> TxnOptions {
    TxnOptions {
        mode: TxnMode::Optimistic,
        max_mutations: 0,
        max_write_bytes: 0,
        deadline: scope.deadline(),
    }
}

/// The per-bucket sums of the scope's namespace (module docs, "Sum").
pub(crate) async fn levels<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
) -> Result<MeteringLevelsAnswer, Failure> {
    // SEAM-03 INV-MD-02: (S4.20 P5a; the SEAM-03 owner's condition on nv-stx5 L3) plain snapshot reads only: an
    // optimistic read-only transaction, its range scans unlocked (no get_for_update, no locking read), rolled back and
    // never committed
    let mut t = md.begin(scope, read_only(scope)).await?;
    let r = sum(&mut t).await;
    // read only: nothing to commit
    let _ = t.rollback().await;
    r
}

async fn sum<T: GuardedTxn>(t: &mut T) -> Result<MeteringLevelsAnswer, Failure> {
    let limit = || Failure::Refused(Refusal::Bounds);
    let mut by_bucket: BTreeMap<[u8; 16], (i64, i64)> = BTreeMap::new();
    let mut range = ScopedRange::<UsageCounterShard>::family();
    for _ in 0..MAX_SHARD_PAGES {
        let rows = t.scan(&range, MAX_SCAN_READ).await?;
        let full = u32::try_from(rows.len()).ok() == Some(MAX_SCAN_READ);
        let mut last = None;
        for (k, v) in &rows {
            last = Some(*k);
            // a namespace grant's shard (0x03) is not a bucket's level
            let QuotaScope::Bucket(bucket) = k.scope else {
                continue;
            };
            let committed = v.record.committed;
            let e = by_bucket.entry(*bucket.as_bytes()).or_insert((0, 0));
            // SEAM-25 INV-BIL-23: (§3.13) storage.logical_retained = ADM 0x0001 + 0x0002, storage.staged = ADM 0x0003
            match k.dimension {
                DIM_LIVE | DIM_RETAINED => {
                    e.0 = e.0.checked_add(committed).ok_or_else(limit)?;
                }
                DIM_STAGED => {
                    e.1 = e.1.checked_add(committed).ok_or_else(limit)?;
                }
                _ => {}
            }
            if by_bucket.len() > MAX_METERING_LEVEL_BUCKETS {
                return Err(limit());
            }
        }
        match (full, last) {
            (true, Some(k)) => range = ScopedRange::<UsageCounterShard>::family().after(k),
            _ => {
                return Ok(MeteringLevelsAnswer {
                    buckets: by_bucket
                        .into_iter()
                        .map(|(b, (logical_retained, staged))| BucketLevelsRow {
                            bucket_id: hex(&b),
                            logical_retained,
                            staged,
                        })
                        .collect(),
                });
            }
        }
    }
    tracing::warn!(
        pages = MAX_SHARD_PAGES,
        "provider records: more usage counter shards than one levels read takes; refused"
    );
    Err(limit())
}
