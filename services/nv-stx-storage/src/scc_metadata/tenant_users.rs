//! S4.19 task 1 (WP-D3-19, read-only inventories, slice 3): CP-019's answers to CP-023's forwarded tenant user reads,
//! `metadata.tenant_users.get` (`GET /v1/tenants/{tenant_id}/users/{principal_id}`) and `metadata.tenant_users.list`
//! (`GET /v1/tenants/{tenant_id}/users`, the caller's own home tenant), behind the supervisor-channel checks and
//! allowlist ([`super::allowed`]).
//!
//! - **Input.** `target_chain` exactly `[tenant]` (the agent builds it from the session's home tenant), field 4 and
//!   field 14 (≥ 1); the get's one path parameter `principal_id`, a canonical PrincipalId text, and the list's none; no
//!   query, `If-Match` or body. Anything else is malformed.
//! - **Scope (SEAM-03 owner nv-stx5's yes, purpose 42, C2/C5).** A read-only `TenantInventoryRead` scope of the tenant
//!   from the kernel's `TenantInventoryReadGrant` ([`super::ProductHandler::inventory_grant`]), naming the dispatch's
//!   principal as its actor.
//! - **Read (C1).** CP-019's [`read_user`] / [`list_users`]: the owner check and the reads in one transaction that is
//!   rolled back, never committed. Refusals are CP-019's codes as they are: the get's `ERR_CONCEALED_NOT_FOUND`, the
//!   list's `AUZ_DENIED`.
//! - **View (C4; SEAM-14 owner nv-stx7's yes).** A projection of exactly three fields, never the stored body:
//!   `principal_id` in its text form, `kind` by name (`local_user`, `service_account`, `mapped_external`,
//!   `service_identity`, `node_maintenance`, `extension_job`) and `state` by name (`active`, `suspended`, `deleted`). No
//!   credential, PHC, state generation, role binding, login name or home tenant; the root is marked by nothing but its
//!   kind. A kind or state code outside those, an ID that does not parse, a principal homed elsewhere than the tenant
//!   asked or (on the get) another principal than the one asked is `ERR_INTERNAL`, never mapped or skipped. No ETag
//!   (it would carry the state generation). The list is `{"users": [view…], "truncated": bool}` in principal-ID byte
//!   order: `truncated` exactly when CP-019 saw a row past the first 256 (nv-stx7's (11)); no count, no continuation.

use nv_stx_cp_019_tikv_metadata::tenant_users::{UserReader, list_users, read_user};
use nv_stx_errors::{ErrorCode, err};
use nv_stx_metadata::records::cluster_session::{
    PRINCIPAL_ACTIVE, PRINCIPAL_DELETED, PRINCIPAL_SUSPENDED, PrincipalRecord,
};
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse};
use nv_stx_types::id::{PrincipalId, TenantId};

use super::limits::{problem, tenant_of};

/// The operation CP-023 names through `metadata.dispatch` for the get route.
pub(crate) const OP_TENANT_USERS_GET: &str = "metadata.tenant_users.get";
/// The operation CP-023 names through `metadata.dispatch` for the list route.
pub(crate) const OP_TENANT_USERS_LIST: &str = "metadata.tenant_users.list";
/// The get's one path parameter.
const PARAM_PRINCIPAL_ID: &str = "principal_id";

/// A checked user read: nothing granted or read yet.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct UserReadInput {
    pub(super) tenant: TenantId,
    pub(super) actor: PrincipalId,
    pub(super) principal_state_generation: u64,
    /// The get's principal; `None` on the list.
    pub(super) principal: Option<PrincipalId>,
}

/// `request`'s [`UserReadInput`] (module docs, "Input").
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`.
pub(super) fn read_input(request: &DispatchRequest) -> Result<UserReadInput, ErrorCode> {
    let get = request.operation == OP_TENANT_USERS_GET;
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
    {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let principal = match (get, request.path_params.as_slice()) {
        (false, []) => None,
        // CP-023 forwards only a canonical ID; anything else is a host defect, never read
        (true, [p]) if p.name == PARAM_PRINCIPAL_ID => Some(
            PrincipalId::parse_text(&p.value)
                .ok()
                .filter(|x| x.to_text() == p.value)
                .ok_or(err::ERR_MALFORMED_MESSAGE)?,
        ),
        _ => return Err(err::ERR_MALFORMED_MESSAGE),
    };
    Ok(UserReadInput {
        tenant,
        actor,
        principal_state_generation: request.principal_state_generation,
        principal,
    })
}

/// The `UserView` of `p` as read for `tenant` (and, on the get, `asked`) (module docs, "View"); `None` (an
/// `ERR_INTERNAL`) for anything outside the record's rules.
pub(super) fn view_of(
    p: &PrincipalRecord,
    tenant: TenantId,
    asked: Option<PrincipalId>,
) -> Option<serde_json::Value> {
    let id = PrincipalId::from_bytes(<[u8; 16]>::try_from(p.principal_id.as_slice()).ok()?).ok()?;
    let home =
        TenantId::from_bytes(<[u8; 16]>::try_from(p.home_tenant_id.as_slice()).ok()?).ok()?;
    // SEAM-03 INV-MD-02: the row answered is a principal homed in the tenant asked (and the one asked), or nothing is
    // served
    if home != tenant || asked.is_some_and(|a| a != id) {
        return None;
    }
    // SEAM-02 INV-DM-42: one name per PrincipalKind code; every other code is refused, never mapped
    let kind = match p.kind {
        1 => "local_user",
        2 => "service_account",
        3 => "mapped_external",
        4 => "service_identity",
        5 => "node_maintenance",
        6 => "extension_job",
        _ => return None,
    };
    let state = match p.state {
        PRINCIPAL_ACTIVE => "active",
        PRINCIPAL_SUSPENDED => "suspended",
        PRINCIPAL_DELETED => "deleted",
        _ => return None,
    };
    // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C4) these three fields and nothing else
    Some(serde_json::json!({
        "principal_id": id.to_text(),
        "kind": kind,
        "state": state,
    }))
}

impl super::ProductHandler {
    /// `metadata.tenant_users.get` / `.list` (module docs).
    pub(super) fn tenant_user_read(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let input = match read_input(request) {
            Ok(i) => i,
            Err(code) => return problem(code, id),
        };
        // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C5) the scope comes from the
        // kernel's read-only grant over the live view
        let grant = match self.inventory_grant(input.tenant, request.deadline_unix_ms) {
            Ok(g) => g,
            Err(code) => return problem(code, id),
        };
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_tenant_inventory_read(
            grant,
            input.actor,
        );
        let reader = UserReader {
            actor: input.actor,
            principal_state_generation: input.principal_state_generation,
            action: if input.principal.is_some() {
                nv_stx_auth::catalogue::ACTION_TENANT_USERS_GET
            } else {
                nv_stx_auth::catalogue::ACTION_TENANT_USERS_LIST
            },
        };
        let authority = self.authority.authority();
        let read = match input.principal {
            Some(p) => self
                .rt
                .block_on(read_user(authority, &md_scope, &reader, p))
                .map(|u| (vec![u], None)),
            None => self
                .rt
                .block_on(list_users(authority, &md_scope, &reader))
                .map(|l| (l.users, Some(l.truncated))),
        };
        let (rows, truncated) = match read {
            Ok(r) => r,
            Err(e) => {
                tracing::info!(code = %e.code(), "SCC tenant user read refused by CP-019");
                return problem(e.code(), id);
            }
        };
        let Some(views) = rows
            .iter()
            .map(|p| view_of(p, input.tenant, input.principal))
            .collect::<Option<Vec<_>>>()
        else {
            tracing::error!("SCC tenant user read: a stored principal has no view; nothing served");
            return problem(err::ERR_INTERNAL, id);
        };
        let body = match (truncated, views.as_slice()) {
            (None, [v]) => v.to_string(),
            (Some(t), _) => serde_json::json!({ "users": views, "truncated": t }).to_string(),
            _ => return problem(err::ERR_INTERNAL, id),
        };
        DispatchResponse {
            status: 200,
            body: body.into_bytes(),
            etag_revision: None,
            audit_ref: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests;
