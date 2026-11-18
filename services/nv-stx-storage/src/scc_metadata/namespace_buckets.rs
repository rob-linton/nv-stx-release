//! S4.19 task 1 (WP-D3-19, read-only inventories, slice 2): CP-019's answers to CP-023's forwarded namespace bucket
//! reads, `metadata.namespace_buckets.get` (`GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}`) and
//! `metadata.namespace_buckets.list` (`GET /v1/namespaces/{namespace_id}/buckets`), behind the supervisor-channel
//! checks and allowlist ([`super::allowed`]).
//!
//! - **Input.** `target_chain` exactly `[tenant, namespace, bucket]` for the get and `[tenant, namespace]` for the list
//!   (the agent builds the tenant from the session's home tenant and the rest from the path's IDs), field 4 and field 14
//!   (≥ 1); no path parameter, query, `If-Match` or body. Anything else is malformed.
//! - **Scope (SEAM-03 owner nv-stx5's C2).** The namespace usage read's own: a `LimitsAdmin` scope of the namespace
//!   target from the kernel's `LimitsAdminGrant` ([`super::ProductHandler::limits_grant`]), naming the dispatch's
//!   principal as its actor. The kernel mints it only for a live, `Active` namespace of the chain's tenant, so an
//!   unknown namespace and another tenant's are the concealed not-found before anything is read. No new scope purpose
//!   and no gate change.
//! - **Read (C1, C5, C6).** CP-019's [`read_bucket`] / [`list_buckets`]: the owner check and the `0x03` reads in one
//!   transaction that is rolled back, never committed; keys and range from the scope. Refusals are CP-019's codes as
//!   they are: `ERR_CONCEALED_NOT_FOUND` for every refused caller and a missing bucket on both routes, and
//!   `MD_BOUND_EXCEEDED` for a namespace over the list's bound.
//! - **View (C3; SEAM-14 owner nv-stx7's conditions 7 and 8).** A projection of exactly six fields, never the stored
//!   body: `namespace_id`, `bucket_id` and `owner_principal` in their text forms (the owner is its opaque principal ID
//!   only: no login or display name, credential, session or binding), `name` (the stored bytes as UTF-8), `state` as its
//!   name (`active`, `deleting`) and `generation`, the record's `record_revision` as a decimal string. Nothing else:
//!   no creation time, versioning, encryption profile, context, policy or pipeline generation, folder flag or provider
//!   attachment. A name that is not UTF-8, a state code outside those two, a revision of 0, an ID that does not parse
//!   and a record that names another bucket than its row (or than the one asked) are `ERR_INTERNAL` (500), never mapped,
//!   made lossy or skipped. The get's ETag is the generation; the list is `{"buckets": [view, ...]}` with no ETag, no
//!   count and no continuation.
//! - **Owner's tenant (nv-stx7's condition 9).** Not checked here: the owner principal's home tenant is not in any row
//!   this scope reads (a `PrincipalId` encodes no tenant, BucketRecord and its context carry none, and the value
//!   header's owner stamp is the bucket's own), and the `LimitsAdmin` gate pins `0x04` reads to the actor. Reading the
//!   owner's `0x04` would need a gate change, so nothing is implemented for it (left to the SEAM-14 owner).

use nv_stx_cp_019_tikv_metadata::namespace_buckets::{
    BucketReader, NamespaceBucket, list_buckets, read_bucket,
};
use nv_stx_errors::{ErrorCode, err};
use nv_stx_metadata::records::policy_state::BucketState;
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BucketId, PrincipalId};

use super::limits::{mint_commit, problem};

/// The operation CP-023 names through `metadata.dispatch` for the get route.
pub(crate) const OP_NAMESPACE_BUCKETS_GET: &str = "metadata.namespace_buckets.get";
/// The operation CP-023 names through `metadata.dispatch` for the list route.
pub(crate) const OP_NAMESPACE_BUCKETS_LIST: &str = "metadata.namespace_buckets.list";

/// A checked bucket read: nothing granted or read yet.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct BucketReadInput {
    pub(super) scope: NamespaceScope,
    /// The get's bucket; `None` for the list.
    pub(super) bucket: Option<BucketId>,
    pub(super) actor: PrincipalId,
    pub(super) principal_state_generation: u64,
}

/// `request`'s [`BucketReadInput`] (module docs, "Input"); `get` names the get route's shape.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`.
pub(super) fn read_input(
    request: &DispatchRequest,
    get: bool,
) -> Result<BucketReadInput, ErrorCode> {
    let (scope, bucket) = match (get, request.target_chain.as_slice()) {
        (true, [t, n, b]) if b.kind == ScopeKind::Bucket as i32 => {
            let bucket = <[u8; 16]>::try_from(b.id.as_slice())
                .ok()
                .and_then(|i| BucketId::from_bytes(i).ok())
                .ok_or(err::ERR_MALFORMED_MESSAGE)?;
            (
                super::chain_scope(&[t.clone(), n.clone()]).ok_or(err::ERR_MALFORMED_MESSAGE)?,
                Some(bucket),
            )
        }
        (false, chain @ [_, _]) => (
            super::chain_scope(chain).ok_or(err::ERR_MALFORMED_MESSAGE)?,
            None,
        ),
        _ => return Err(err::ERR_MALFORMED_MESSAGE),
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
    Ok(BucketReadInput {
        scope,
        bucket,
        actor,
        principal_state_generation: request.principal_state_generation,
    })
}

fn id16(b: &[u8]) -> Option<[u8; 16]> {
    <[u8; 16]>::try_from(b).ok()
}

/// The `BucketView` of `b`, read in `scope` (module docs, "View"); `None` (an `ERR_INTERNAL`) for anything outside the
/// record's rules.
pub(super) fn view_of(b: &NamespaceBucket, scope: &NamespaceScope) -> Option<serde_json::Value> {
    let bucket = BucketId::from_bytes(id16(&b.record.bucket_id)?).ok()?;
    // SEAM-03 INV-MD-02: the record answered is the row's own bucket, or nothing is served
    if bucket != b.bucket {
        return None;
    }
    // (nv-stx7's condition 8) the owner is its opaque principal ID only
    let owner = PrincipalId::from_bytes(id16(&b.record.owner_principal)?).ok()?;
    // a stored name is shown exactly or not at all: never a lossy conversion
    let name = core::str::from_utf8(&b.record.name).ok()?;
    let state = match b.record.state {
        s if s == BucketState::Active as i32 => "active",
        s if s == BucketState::Deleting as i32 => "deleting",
        // CP-019 never answers a Tombstoned bucket; an unknown code is never mapped
        _ => return None,
    };
    if b.revision == 0 {
        return None;
    }
    // (nv-stx5's C3, nv-stx7's conditions 7 and 8) these six fields and nothing else
    Some(serde_json::json!({
        "namespace_id": scope.namespace.to_text(),
        "bucket_id": bucket.to_text(),
        "name": name,
        "state": state,
        // generations in JSON are decimal strings (SEAM-02)
        "generation": b.revision.to_string(),
        "owner_principal": owner.to_text(),
    }))
}

/// The 200 of a read that CP-019 answered with `rows` (module docs, "View"): the get's one view with its ETag, or the
/// list's views; `ERR_INTERNAL` when any row has no view or the get's row is not the bucket asked.
pub(super) fn answer(
    id: &[u8; 16],
    input: &BucketReadInput,
    rows: &[NamespaceBucket],
) -> DispatchResponse {
    let Some(views) = rows
        .iter()
        .map(|b| view_of(b, &input.scope))
        .collect::<Option<Vec<_>>>()
    else {
        tracing::error!("SCC namespace bucket read: a stored bucket has no view; nothing served");
        return problem(err::ERR_INTERNAL, id);
    };
    let (body, etag_revision) = match (input.bucket, rows, views.as_slice()) {
        (Some(asked), [b], [v]) if b.bucket == asked => (v.to_string(), Some(b.revision)),
        (None, _, _) => (serde_json::json!({ "buckets": views }).to_string(), None),
        _ => return problem(err::ERR_INTERNAL, id),
    };
    DispatchResponse {
        status: 200,
        body: body.into_bytes(),
        etag_revision,
        audit_ref: Vec::new(),
    }
}

impl super::ProductHandler {
    /// `metadata.namespace_buckets.get` / `.list` (module docs).
    pub(super) fn namespace_bucket_read(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let get = request.operation == OP_NAMESPACE_BUCKETS_GET;
        let input = match read_input(request, get) {
            Ok(i) => i,
            Err(code) => return problem(code, id),
        };
        // SEAM-03 INV-MD-02: the scope comes from the kernel's grant over the live view, the namespace target's
        let (grant, _) = match self.limits_grant(
            input.scope.tenant,
            Some(input.scope.namespace),
            request.deadline_unix_ms,
        ) {
            Ok(g) => g,
            Err(code) => return problem(code, id),
        };
        let commit = match mint_commit() {
            Ok(c) => c,
            Err(code) => return problem(code, id),
        };
        let md_scope =
            nv_stx_metadata::authority::MetadataScope::for_limits_admin(grant, commit, input.actor);
        let reader = BucketReader {
            actor: input.actor,
            principal_state_generation: input.principal_state_generation,
            action: if get {
                nv_stx_auth::catalogue::ACTION_NAMESPACE_BUCKETS_GET
            } else {
                nv_stx_auth::catalogue::ACTION_NAMESPACE_BUCKETS_LIST
            },
        };
        let authority = self.authority.authority();
        let read = match input.bucket {
            Some(bucket) => self
                .rt
                .block_on(read_bucket(authority, &md_scope, &reader, bucket))
                .map(|b| vec![b]),
            None => self
                .rt
                .block_on(list_buckets(authority, &md_scope, &reader)),
        };
        match read {
            Ok(rows) => answer(id, &input, &rows),
            Err(e) => {
                tracing::info!(code = %e.code(), "SCC namespace bucket read refused by CP-019");
                problem(e.code(), id)
            }
        }
    }
}

#[cfg(test)]
mod tests;
