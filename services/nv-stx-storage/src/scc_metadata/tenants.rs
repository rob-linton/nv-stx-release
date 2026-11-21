//! S4.19 task 1 (WP-D3-19, read-only inventories, slice 1): CP-019's answers to CP-023's forwarded tenant reads,
//! `metadata.tenants.get` (`GET /v1/tenants/{tenant_id}`) and `metadata.tenants.list` (`GET /v1/tenants`, the caller's
//! own home tenant), behind the supervisor-channel checks and allowlist ([`super::allowed`]).
//!
//! - **Input.** `target_chain` exactly `[tenant]` (the agent builds it from the session's home tenant), field 4 and
//!   field 14 (≥ 1); no path parameter, query, `If-Match` or body. Anything else is malformed.
//! - **Scope (SEAM-03 owner nv-stx5's C2).** The tenant limits read's own: a `LimitsAdmin` scope of the tenant target
//!   from the kernel's `LimitsAdminGrant` ([`super::ProductHandler::limits_grant`]), naming the dispatch's principal as
//!   its actor. No new scope purpose and no gate change.
//! - **Read (C1).** CP-019's [`read_tenant`] / [`list_own_tenant`]: the owner check and the `0x01` get in one
//!   transaction that is rolled back, never committed. Refusals are CP-019's codes as they are: the get's
//!   `ERR_CONCEALED_NOT_FOUND`, the list's `AUZ_DENIED`.
//! - **View (C3, nv-stx7's condition 7).** A projection of exactly five fields, never the stored body: `tenant_id` and
//!   `root_principal` in their text forms, `name`, `state` as its name (`active`, `suspended`, `deleted`), and
//!   `state_generation` as a decimal string. A state code outside those, a generation of 0, an ID that does not parse
//!   or a record of another tenant than the one asked is `ERR_INTERNAL`, never mapped or skipped. The get's ETag is the
//!   state generation; the list is `{"tenants": [view]}` with no ETag, no count and no continuation.

use nv_stx_cp_019_tikv_metadata::tenants::{TenantReader, list_own_tenant, read_tenant};
use nv_stx_errors::{ErrorCode, err};
use nv_stx_metadata::records::tenant_record::{
    TENANT_ACTIVE, TENANT_DELETED, TENANT_SUSPENDED, TenantRecord,
};
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse};
use nv_stx_types::id::{PrincipalId, TenantId};

use super::limits::{mint_commit, problem, tenant_of};

/// The operation CP-023 names through `metadata.dispatch` for the get route.
pub(crate) const OP_TENANTS_GET: &str = "metadata.tenants.get";
/// The operation CP-023 names through `metadata.dispatch` for the list route.
pub(crate) const OP_TENANTS_LIST: &str = "metadata.tenants.list";

/// A checked tenant read: nothing granted or read yet.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct TenantReadInput {
    pub(super) tenant: TenantId,
    pub(super) actor: PrincipalId,
    pub(super) principal_state_generation: u64,
}

/// `request`'s [`TenantReadInput`] (module docs, "Input").
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`.
pub(super) fn read_input(request: &DispatchRequest) -> Result<TenantReadInput, ErrorCode> {
    let tenant = tenant_of(&request.target_chain).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let actor = request
        .principal
        .as_ref()
        .and_then(|p| p.to_domain())
        .map(|p| p.principal)
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    // SEAM-14 INV-AUZ-62: the owner check needs the generation the session was verified at; 0 names none
    if request.principal_state_generation == 0
        || request.if_match.is_some()
        || !request.body.is_empty()
        || !request.query.is_empty()
        || !request.path_params.is_empty()
    {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    Ok(TenantReadInput {
        tenant,
        actor,
        principal_state_generation: request.principal_state_generation,
    })
}

/// The `TenantView` of `t` as read for `asked` (module docs, "View"); `None` (an `ERR_INTERNAL`) for anything outside
/// the record's rules.
pub(super) fn view_of(t: &TenantRecord, asked: TenantId) -> Option<serde_json::Value> {
    let tenant = TenantId::from_bytes(<[u8; 16]>::try_from(t.tenant_id.as_slice()).ok()?).ok()?;
    // SEAM-03 INV-MD-02: the record answered is the tenant asked for, or nothing is served
    if tenant != asked {
        return None;
    }
    let root =
        PrincipalId::from_bytes(<[u8; 16]>::try_from(t.root_principal.as_slice()).ok()?).ok()?;
    let state = match t.state {
        TENANT_ACTIVE => "active",
        TENANT_SUSPENDED => "suspended",
        TENANT_DELETED => "deleted",
        _ => return None,
    };
    if t.state_generation == 0 {
        return None;
    }
    // (nv-stx5's C3, nv-stx7's condition 7) these five fields and nothing else
    Some(serde_json::json!({
        "tenant_id": tenant.to_text(),
        "name": t.name,
        "state": state,
        "root_principal": root.to_text(),
        // generations in JSON are decimal strings (SEAM-02)
        "state_generation": t.state_generation.to_string(),
    }))
}

impl super::ProductHandler {
    /// `metadata.tenants.get` / `.list` (module docs).
    pub(super) fn tenant_read(&self, id: &[u8; 16], request: &DispatchRequest) -> DispatchResponse {
        let get = request.operation == OP_TENANTS_GET;
        let input = match read_input(request) {
            Ok(i) => i,
            Err(code) => return problem(code, id),
        };
        // SEAM-03 INV-MD-02: the scope comes from the kernel's grant over the live view, the tenant target's
        let (grant, _) = match self.limits_grant(input.tenant, None, request.deadline_unix_ms) {
            Ok(g) => g,
            Err(code) => return problem(code, id),
        };
        let commit = match mint_commit() {
            Ok(c) => c,
            Err(code) => return problem(code, id),
        };
        let md_scope =
            nv_stx_metadata::authority::MetadataScope::for_limits_admin(grant, commit, input.actor);
        let reader = TenantReader {
            actor: input.actor,
            principal_state_generation: input.principal_state_generation,
            action: if get {
                nv_stx_auth::catalogue::ACTION_TENANTS_GET
            } else {
                nv_stx_auth::catalogue::ACTION_TENANTS_LIST
            },
        };
        let authority = self.authority.authority();
        let read = if get {
            self.rt
                .block_on(read_tenant(authority, &md_scope, &reader))
                .map(|t| vec![t])
        } else {
            self.rt
                .block_on(list_own_tenant(authority, &md_scope, &reader))
        };
        let rows = match read {
            Ok(r) => r,
            Err(e) => {
                tracing::info!(code = %e.code(), "SCC tenant read refused by CP-019");
                return problem(e.code(), id);
            }
        };
        let Some(views) = rows
            .iter()
            .map(|t| view_of(t, input.tenant))
            .collect::<Option<Vec<_>>>()
        else {
            tracing::error!("SCC tenant read: the stored tenant has no view; nothing served");
            return problem(err::ERR_INTERNAL, id);
        };
        let (body, etag_revision) = match (get, rows.as_slice(), views.as_slice()) {
            (true, [t], [v]) => (v.to_string(), Some(t.state_generation)),
            (false, [_], [_]) => (serde_json::json!({ "tenants": views }).to_string(), None),
            _ => return problem(err::ERR_INTERNAL, id),
        };
        DispatchResponse {
            status: 200,
            body: body.into_bytes(),
            etag_revision,
            audit_ref: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests;
