//! S4.19 task 1 slice 5 (WP-D3-19, SEAM-14 §3.22's super-admin answer, tenants only): CP-019's answers to CP-023's
//! forwarded system tenant reads, `metadata.system_tenants.get` (`GET /v1/tenants/{tenant_id}`) and
//! `metadata.system_tenants.list` (`GET /v1/tenants`) for a system caller, behind the supervisor-channel checks and
//! allowlist ([`super::allowed`]: CP-023 only).
//!
//! - **Authorization is not here.** The agent asked this storage's `internal.auz.evaluate` over `[System]` for the
//!   route's action before it dispatched (SEAM-14 part I, the S5.8 precedent of [`super::ingress_groups`]): only an
//!   Active System-scope `system.super-admin` or `system.read-only` binding allows it. Storage does not repeat the
//!   decision and names no principal in the scope.
//! - **Input.** `target_chain` exactly `[System(cluster)]`, the cluster this storage's verified catalog names (none:
//!   `ERR_DEPENDENCY_UNAVAILABLE`; another: the system deny `AUZ_DENIED`); the get takes exactly the path parameter
//!   `tenant_id`, the list none; no query, `If-Match` or body. Anything else is malformed. A `tenant_id` that does not
//!   parse (or not canonically) answers exactly as a tenant with no record: the plain `AUZ_NOT_FOUND`.
//! - **Scope (SEAM-03 owner nv-stx5's yes, purpose 44).** `MetadataScope::for_system_inventory_read` over the kernel's
//!   `SystemInventoryReadGrant` (`mint_system_inventory_read_grant`, this storage instance admitted now), with the
//!   dispatch's deadline.
//! - **Read.** CP-019's [`read_tenant_system`] / [`list_tenants_system`]: one transaction rolled back, never committed.
//!   A missing tenant is the PLAIN 404 `AUZ_NOT_FOUND` (a system caller may know every tenant ID; never the concealed
//!   one); the list's cap refusal `MD_BOUND_EXCEEDED` and every store failure keep their own codes.
//! - **View.** The tenant-scope view ([`super::tenants::view_of`]): `tenant_id`, `name`, `state`, `root_principal`,
//!   `state_generation`. The get's ETag is the state generation; the list is `{"tenants": [view]}` in TenantNameIndex
//!   order, with no ETag, count or continuation. A record outside the view's rules is `ERR_INTERNAL`, never skipped.

use std::io;

use nv_stx_cp_019_tikv_metadata::system_tenants::{list_tenants_system, read_tenant_system};
use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_metadata::records::tenant_record::TenantRecord;
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::id::{ClusterId, TenantId};

use super::limits::problem;
use super::tenants::view_of;
use crate::scc_session::SessionResolveDeps;

/// The operation CP-023 names through `metadata.dispatch` for a system caller's tenant get.
pub(crate) const OP_SYSTEM_TENANTS_GET: &str = "metadata.system_tenants.get";
/// The operation CP-023 names through `metadata.dispatch` for a system caller's tenant list.
pub(crate) const OP_SYSTEM_TENANTS_LIST: &str = "metadata.system_tenants.list";
/// The get's one path parameter.
pub(crate) const PARAM_TENANT_ID: &str = "tenant_id";

/// What a checked request asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Asked {
    /// One tenant's record.
    One(TenantId),
    /// Every tenant's.
    All,
}

/// `request`'s [`Asked`] against this storage's `cluster` (module docs, "Input").
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`; `ERR_DEPENDENCY_UNAVAILABLE` with no verified cluster; `AUZ_DENIED` for another cluster's
/// System scope; `AUZ_NOT_FOUND` for a tenant ID that does not parse canonically.
pub(super) fn target(
    request: &DispatchRequest,
    cluster: Option<ClusterId>,
) -> Result<Asked, ErrorCode> {
    let get = request.operation == OP_SYSTEM_TENANTS_GET;
    let [system] = request.target_chain.as_slice() else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    if system.kind != ScopeKind::System as i32
        || request.if_match.is_some()
        || !request.body.is_empty()
        || !request.query.is_empty()
    {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let param = match (get, request.path_params.as_slice()) {
        (true, [p]) if p.name == PARAM_TENANT_ID => Some(p),
        (false, []) => None,
        _ => return Err(err::ERR_MALFORMED_MESSAGE),
    };
    let cluster = cluster.ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
    // SEAM-03 INV-MD-02: the system scope is this storage's own cluster, from its verified catalog, never the request's
    if system.id.as_slice() != cluster.as_bytes() {
        tracing::warn!("SCC system tenant read: a system scope of another cluster; refused");
        return Err(auz::AUZ_DENIED);
    }
    match param {
        None => Ok(Asked::All),
        // the typed ID must round-trip to the very text sent; anything else is a tenant with no record
        Some(p) => TenantId::parse_text(&p.value)
            .ok()
            .filter(|t| t.to_text() == p.value)
            .map(Asked::One)
            .ok_or(auz::AUZ_NOT_FOUND),
    }
}

/// The tenant a stored record names, for its view.
fn tenant_of_record(t: &TenantRecord) -> Option<TenantId> {
    TenantId::from_bytes(<[u8; 16]>::try_from(t.tenant_id.as_slice()).ok()?).ok()
}

/// The 200 answer to `asked` from CP-019's `rows` (module docs, "View").
///
/// # Errors
/// `ERR_INTERNAL` for a record outside the view's rules (or of another tenant than the one asked).
pub(super) fn render(
    asked: Asked,
    rows: &[TenantRecord],
) -> Result<(Vec<u8>, Option<u64>), ErrorCode> {
    match (asked, rows) {
        (Asked::One(t), [r]) => {
            let v = view_of(r, t).ok_or(err::ERR_INTERNAL)?;
            Ok((v.to_string().into_bytes(), Some(r.state_generation)))
        }
        (Asked::One(_), _) => Err(err::ERR_INTERNAL),
        (Asked::All, rows) => {
            let views = rows
                .iter()
                .map(|r| tenant_of_record(r).and_then(|t| view_of(r, t)))
                .collect::<Option<Vec<_>>>()
                .ok_or(err::ERR_INTERNAL)?;
            Ok((
                serde_json::json!({ "tenants": views })
                    .to_string()
                    .into_bytes(),
                None,
            ))
        }
    }
}

/// `metadata.system_tenants.get` / `.list` (module docs), over `deps` and the kernel clock reading `clock`.
pub(crate) fn answer<D: SessionResolveDeps>(
    deps: &D,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> DispatchResponse {
    let asked = match target(request, deps.cluster()) {
        Ok(a) => a,
        Err(code) => return problem(code, id),
    };
    let deadline = match super::deadline_of(request.deadline_unix_ms, clock) {
        Ok(d) => d,
        Err(code) => return problem(code, id),
    };
    let live = match deps.live() {
        Ok(l) => l,
        Err(code) => return problem(code, id),
    };
    // SEAM-03 INV-MD-02: (purpose 44) the scope comes from the kernel's grant over the live view, never the request
    let grant = match nv_stx_kernel::authority::mint_system_inventory_read_grant(
        &live,
        deps.local(),
        deadline,
    ) {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC system tenant read: grant refused");
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        }
    };
    let scope = MetadataScope::for_system_inventory_read(grant);
    let read = match asked {
        Asked::One(t) => deps
            .block_on(read_tenant_system(deps.authority(), &scope, t))
            .map(|r| r.into_iter().collect::<Vec<_>>()),
        Asked::All => deps.block_on(list_tenants_system(deps.authority(), &scope)),
    };
    let rows = match read {
        Ok(rows) => rows,
        Err(e) => {
            tracing::info!(code = %e.code(), "SCC system tenant read refused by CP-019");
            return problem(e.code(), id);
        }
    };
    // (SEAM-14 §3.22, nv-stx7's condition 3) a missing tenant is the plain 404 for a system caller, never concealed
    if matches!(asked, Asked::One(_)) && rows.is_empty() {
        return problem(auz::AUZ_NOT_FOUND, id);
    }
    match render(asked, &rows) {
        Ok((body, etag_revision)) => DispatchResponse {
            status: 200,
            body,
            etag_revision,
            audit_ref: Vec::new(),
        },
        Err(code) => {
            tracing::error!("SCC system tenant read: a stored tenant has no view; nothing served");
            problem(code, id)
        }
    }
}

#[cfg(test)]
mod tests;
