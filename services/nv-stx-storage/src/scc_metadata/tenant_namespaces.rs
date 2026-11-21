//! S4.19 task 1 (WP-D3-19, read-only inventories, slice 4): CP-019's answers to CP-023's forwarded namespace reads,
//! `metadata.tenant_namespaces.list` (`GET /v1/tenants/{tenant_id}/namespaces`) and `metadata.namespaces.get`
//! (`GET /v1/namespaces/{namespace_id}`), behind the supervisor-channel checks and allowlist ([`super::allowed`]).
//!
//! - **Input.** `target_chain` exactly `[tenant]` for the list and `[tenant, namespace]` for the get (the agent builds
//!   the tenant from the session's home tenant), field 4 and field 14 (≥ 1); no path parameter, query, `If-Match` or
//!   body. Anything else is malformed.
//! - **Source (SEAM-03 OD-MD-36).** No namespace record body exists: the verified catalog stand-in answers which
//!   namespaces a tenant owns, as for the tenant `/usage` read. Its signature is verified at load; a catalog that fails
//!   to verify is never loaded (`catalog_source`), so it is the absent catalog here. With none, both routes answer
//!   `ERR_DEPENDENCY_UNAVAILABLE`, the tenant `/usage` answer, never an empty 200 (SEAM-03 owner nv-stx5's (e), SEAM-14
//!   owner nv-stx7's condition 4). The get asks before its grant: the namespace's liveness that the kernel's grant needs
//!   is the catalog's too, and without a catalog the grant's refusal would read as a missing namespace.
//! - **Scope.** The limits reads' own: a `LimitsAdmin` scope from the kernel's `LimitsAdminGrant`
//!   ([`super::ProductHandler::limits_grant`]), naming the dispatch's principal as its actor: the tenant target for the
//!   list, the namespace target for the get (minted only for a live namespace of the chain's tenant, so another
//!   tenant's namespace and an unknown one are the concealed not-found before anything is read). No new scope purpose
//!   and no gate change.
//! - **Read.** CP-019's [`list_namespaces`] / [`read_namespace`]: the owner check alone in one transaction that is
//!   rolled back, then the catalog. Refusals are CP-019's codes as they are: the list's `AUZ_DENIED` and
//!   `MD_BOUND_EXCEEDED`, the get's `ERR_CONCEALED_NOT_FOUND`.
//! - **View (nv-stx7's condition 4).** Exactly two fields: `namespace_id` and `tenant_id` in their text forms; nothing
//!   of the catalog row (no mirror, owner, default bucket profile or authority stand-in). The tenant is the scope's. No
//!   ETag (no namespace revision exists); the list is `{"namespaces": [view, ...]}` in `NamespaceId` byte order, no
//!   count and no continuation.

use nv_stx_cp_019_tikv_metadata::tenant_namespaces::{
    NamespaceReader, TenantNamespaceSource, list_namespaces, read_namespace,
};
use nv_stx_errors::{ErrorCode, err};
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse};
use nv_stx_types::id::{NamespaceId, PrincipalId, TenantId};

use super::limits::{mint_commit, problem, tenant_of};

/// The operation CP-023 names through `metadata.dispatch` for the list route.
pub(crate) const OP_TENANT_NAMESPACES_LIST: &str = "metadata.tenant_namespaces.list";
/// The operation CP-023 names through `metadata.dispatch` for the get route.
pub(crate) const OP_NAMESPACES_GET: &str = "metadata.namespaces.get";

/// A checked namespace read: nothing granted or read yet.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct NamespaceReadInput {
    pub(super) tenant: TenantId,
    /// The get's namespace; `None` for the list.
    pub(super) namespace: Option<NamespaceId>,
    pub(super) actor: PrincipalId,
    pub(super) principal_state_generation: u64,
}

/// `request`'s [`NamespaceReadInput`] (module docs, "Input"); `get` names the get route's shape.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`.
pub(super) fn read_input(
    request: &DispatchRequest,
    get: bool,
) -> Result<NamespaceReadInput, ErrorCode> {
    let (tenant, namespace) = if get {
        let s = super::chain_scope(&request.target_chain).ok_or(err::ERR_MALFORMED_MESSAGE)?;
        (s.tenant, Some(s.namespace))
    } else {
        (
            tenant_of(&request.target_chain).ok_or(err::ERR_MALFORMED_MESSAGE)?,
            None,
        )
    };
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
    Ok(NamespaceReadInput {
        tenant,
        namespace,
        actor,
        principal_state_generation: request.principal_state_generation,
    })
}

/// The get's catalog precondition (module docs, "Source"): `ERR_DEPENDENCY_UNAVAILABLE` when `source` (the verified
/// catalog stand-in) has no answer for `tenant`.
pub(super) fn catalog_present<S: TenantNamespaceSource + ?Sized>(
    source: &S,
    tenant: &TenantId,
) -> Result<(), ErrorCode> {
    match source.tenant_namespaces(tenant) {
        Some(_) => Ok(()),
        // SEAM-03 INV-MD-61 OD-MD-36: no catalog is an error, never a namespace that does not exist
        None => {
            tracing::warn!("SCC namespace read: no verified catalog; refused");
            Err(err::ERR_DEPENDENCY_UNAVAILABLE)
        }
    }
}

/// The `NamespaceView` of `namespace` of `tenant` (module docs, "View"): these two fields and nothing else.
pub(super) fn view_of(tenant: TenantId, namespace: NamespaceId) -> serde_json::Value {
    serde_json::json!({
        "namespace_id": namespace.to_text(),
        "tenant_id": tenant.to_text(),
    })
}

/// The 200 of a read CP-019 answered with `namespaces` of the input's tenant: the get's one view (which must be the
/// namespace asked, else `ERR_INTERNAL`) or the list's views in the order given. No ETag either way.
pub(super) fn answer(
    id: &[u8; 16],
    input: &NamespaceReadInput,
    namespaces: &[NamespaceId],
) -> DispatchResponse {
    let views: Vec<_> = namespaces
        .iter()
        .map(|n| view_of(input.tenant, *n))
        .collect();
    let body = match (input.namespace, namespaces, views.as_slice()) {
        (Some(asked), [n], [v]) if *n == asked => v.to_string(),
        (None, _, _) => serde_json::json!({ "namespaces": views }).to_string(),
        _ => {
            tracing::error!(
                "SCC namespace read: CP-019 answered another namespace; nothing served"
            );
            return problem(err::ERR_INTERNAL, id);
        }
    };
    DispatchResponse {
        status: 200,
        body: body.into_bytes(),
        etag_revision: None,
        audit_ref: Vec::new(),
    }
}

impl super::ProductHandler {
    /// `metadata.tenant_namespaces.list` / `metadata.namespaces.get` (module docs).
    pub(super) fn namespace_read(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let get = request.operation == OP_NAMESPACES_GET;
        let input = match read_input(request, get) {
            Ok(i) => i,
            Err(code) => return problem(code, id),
        };
        if get && let Err(code) = catalog_present(&self.stand_ins, &input.tenant) {
            return problem(code, id);
        }
        // SEAM-03 INV-MD-02: the scope comes from the kernel's grant over the live view, the route target's
        let (grant, _) =
            match self.limits_grant(input.tenant, input.namespace, request.deadline_unix_ms) {
                Ok(g) => g,
                Err(code) => return problem(code, id),
            };
        let commit = match mint_commit() {
            Ok(c) => c,
            Err(code) => return problem(code, id),
        };
        let md_scope =
            nv_stx_metadata::authority::MetadataScope::for_limits_admin(grant, commit, input.actor);
        let reader = NamespaceReader {
            actor: input.actor,
            principal_state_generation: input.principal_state_generation,
            action: if get {
                nv_stx_auth::catalogue::ACTION_NAMESPACES_GET
            } else {
                nv_stx_auth::catalogue::ACTION_TENANT_NAMESPACES_LIST
            },
        };
        let authority = self.authority.authority();
        let read = if get {
            self.rt
                .block_on(read_namespace(
                    authority,
                    &md_scope,
                    &reader,
                    &self.stand_ins,
                ))
                .map(|s| vec![s.namespace])
        } else {
            self.rt.block_on(list_namespaces(
                authority,
                &md_scope,
                &reader,
                &self.stand_ins,
            ))
        };
        match read {
            Ok(namespaces) => answer(id, &input, &namespaces),
            Err(e) => {
                tracing::info!(code = %e.code(), "SCC namespace read refused by CP-019");
                problem(e.code(), id)
            }
        }
    }
}

#[cfg(test)]
mod tests;
