//! S5.8 slice 1 part E (WP-D4-08 task 1): CP-019's answer to CP-023's forwarded ingress-group read, behind the same
//! supervisor-channel checks and allowlist as the limits reads ([`super::allowed`]). It serves the two CP-023 routes
//! `GET S/ingress-groups/{ingress_group_id}` and `.../frontend-config` (CP-023 renders; storage only reads).
//!
//! - `metadata.ingress_group.get`: `target_chain` exactly `[System(cluster)]`, the cluster this storage's verified
//!   catalog names (none: `ERR_DEPENDENCY_UNAVAILABLE`; another: concealed), `path_params` exactly `ingress_group_id`
//!   (its `ig_` text; unparseable: concealed, the same answer as an unknown group), no query. The 200 body is the stored
//!   IngressGroup `0x0B` body (`schema_id` 0x0340) in its canonical encoding, its `record_revision` the ETag revision.
//! - The read runs under an `IngressGroups` scope (`MetadataScope::for_ingress_groups`) of a kernel-minted
//!   `IngressGroupReadGrant` (nv-stx5's SEAM-03 ruling of 15 November 2026, item 3): the kernel mints it only for
//!   CP-023's dispatch under host method 0x0101, so a host or other-provider origin that ever reached here is refused
//!   there too, before any read (concealed), with the dispatch's own deadline. One exact point get (CP-019
//!   `ingress_groups::read_ingress_group`); an absent group is concealed (`ERR_CONCEALED_NOT_FOUND`), and a store
//!   failure keeps its own code, never an empty answer.
//! - The authorization decision (`mgmt:system.ingress_groups.read`) is the agent's, before it dispatches (SEAM-14 part
//!   I); storage does not repeat it and names no principal in the scope.

use std::io;

use nv_stx_cp_019_tikv_metadata::ingress_groups::read_ingress_group;
use nv_stx_errors::{ErrorCode, err};
use nv_stx_kernel::authority::DispatchOriginRef;
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::id::IngressGroupId;

use crate::scc_session::SessionResolveDeps;

/// One ingress group's read (S5.8 slice 1).
pub(crate) const OP_INGRESS_GROUP_GET: &str = "metadata.ingress_group.get";
/// The one path parameter the read takes.
pub(crate) const PARAM_INGRESS_GROUP_ID: &str = "ingress_group_id";

pub(super) fn problem(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id)
        .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
        .unwrap_or(DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
}

/// The origin as the kernel's mint takes it.
pub(super) fn origin_ref(origin: &Origin) -> DispatchOriginRef<'_> {
    match origin {
        Origin::Host => DispatchOriginRef::Host,
        Origin::Provider { code, provider, .. } => DispatchOriginRef::Provider {
            code: *code,
            provider,
        },
    }
}

/// The group `request` names (module docs), against this storage's `cluster`.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for another chain, parameter set or a query (CP-023 builds the request: a host defect);
/// `ERR_DEPENDENCY_UNAVAILABLE` with no verified cluster; `ERR_CONCEALED_NOT_FOUND` for another cluster's system scope or
/// an unparseable group ID.
fn target(
    request: &DispatchRequest,
    cluster: Option<nv_stx_types::id::ClusterId>,
) -> Result<IngressGroupId, ErrorCode> {
    let [system] = request.target_chain.as_slice() else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    let [param] = request.path_params.as_slice() else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    if system.kind != ScopeKind::System as i32
        || param.name != PARAM_INGRESS_GROUP_ID
        || !request.query.is_empty()
    {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let cluster = cluster.ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
    // SEAM-03 INV-MD-02: the system scope is this storage's own cluster, from its verified catalog, never the request's
    if system.id.as_slice() != cluster.as_bytes() {
        tracing::warn!("SCC ingress group read: a system scope of another cluster; concealed");
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    }
    // an unparseable or non-canonical ID answers exactly as an unknown group does: the typed ID must round-trip to the
    // very text sent (nv-stx3's SEAM-17 ruling of 16 November 2026)
    IngressGroupId::parse_text(&param.value)
        .ok()
        .filter(|g| g.to_text() == param.value)
        .ok_or(err::ERR_CONCEALED_NOT_FOUND)
}

/// `metadata.ingress_group.get` (module docs), over `deps` and the kernel clock reading `clock`.
pub(crate) fn answer<D: SessionResolveDeps>(
    deps: &D,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> DispatchResponse {
    let group = match target(request, deps.cluster()) {
        Ok(g) => g,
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
    // SEAM-03 INV-MD-02: (nv-stx5's item 3 (a)) the scope comes from the kernel's grant, minted for CP-023 only
    let grant = match nv_stx_kernel::authority::mint_ingress_groups_read_grant(
        &live,
        deps.local(),
        origin_ref(origin),
        deadline,
    ) {
        Ok(g) => g,
        Err(nv_stx_types::DomainError::ScopeMismatch) => {
            return problem(err::ERR_CONCEALED_NOT_FOUND, id);
        }
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC ingress group read: grant refused");
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        }
    };
    let scope = MetadataScope::for_ingress_groups(grant);
    match deps.block_on(read_ingress_group(deps.authority(), &scope, group)) {
        Ok(Some((body, revision))) => {
            match nv_stx_metadata::records::publication::encode_body(&body) {
                Ok(bytes) => DispatchResponse {
                    status: 200,
                    body: bytes,
                    etag_revision: Some(revision),
                    audit_ref: Vec::new(),
                },
                Err(_) => problem(err::ERR_INTERNAL, id),
            }
        }
        Ok(None) => problem(err::ERR_CONCEALED_NOT_FOUND, id),
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC ingress group read refused by CP-019");
            problem(e.code(), id)
        }
    }
}

// S5.8 slice 2 part E: the ingress-group write
pub(crate) mod put;

#[cfg(test)]
mod tests;
