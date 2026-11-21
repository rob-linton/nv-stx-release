//! S2.7 task 3 slice 1: CP-023's handler for the bucket owner's binding create (SEAM-17 route
//! `POST /v1/namespaces/{namespace_id}/buckets/{bucket_id}/plugin-bindings`, cluster authority, API-B29). The write is
//! CP-019's: CP-023 forwards the inner `metadata.plugin_bindings.create` through the agent (SEAM-16 host method 0x0101
//! `metadata.dispatch`), and storage parses and checks the body, mints the grant and the IDs, and runs the owner check,
//! the replay, the pin and the one transaction (`nv-stx-storage` `scc_metadata::plugin_binding`).
//!
//! Order (each refusal forwards nothing, so nothing is committed):
//! 1. The target chain is exactly `[tenant, namespace, bucket]`, and the dispatch carries what the agent fills (fields
//!    3, 4, 9 and 14); anything else is malformed.
//! 2. The caller is a principal of the target's own tenant; a system principal or another tenant's is the concealed
//!    not-found (SEAM-14 owner nv-stx7's ruling: the owner decision is CP-019's, in the write's transaction, and every
//!    refusal before it looks like an absent bucket).
//! 3. No `If-Match` (`ERR_REVISION_CONFLICT`, 412: a create has no revision; the agent refuses it first).
//! 4. The inner request carries the same `request_id`, chain, deadline and fields 4, 9 and 14, and the body verbatim.
//!
//! CP-019's 201 is answered as it is when it carries the binding's ETag and this namespace's T1 audit reference
//! (INV-MGT-12); a 201 without them, CP-019's ambiguous commit and an unanswered forward are `ERR_OUTCOME_UNKNOWN`
//! reconciled by the key fingerprint; any other answer (a concealed bucket, a pin refusal, a replay conflict) passes
//! through.
//!
//! S2.7 task 3 slice 3: [`change`] serves the owner's `POST …/plugin-bindings/{plugin_binding_id}/enable` and
//! `/disable` the same way, over the chain `[tenant, namespace, bucket]` with the binding as path parameter
//! `plugin_binding_id` (field 6; nv-stx3's SEAM-17 ruling of 16 November 2026: a binding is a sub-resource of the bucket,
//! never a scope), forwarding `metadata.plugin_bindings.enable` or `.disable`; their success is 200, and a 2xx of any
//! other status is not one.
//!
//! S2.7 task 3 slice 4: `PATCH …/plugin-bindings/{plugin_binding_id}/config` is a [`change`] ([`Verb::ConfigUpdate`])
//! that carries its `If-Match` (required: `ERR_PRECONDITION_REQUIRED` without it) and forwards
//! `metadata.plugin_bindings.config.update`; [`config_get`] serves `GET …/config`, a read with no key, forwarding
//! `metadata.plugin_bindings.config.get`. Settings, schema and values are CP-019's and storage's to judge.
//!
//! S2.9 G3: [`config_options`] serves `POST …/config-options/{field_id}/queries`, a read like [`config_get`] whose field
//! 6 names the binding then the field, forwarding `metadata.plugin_bindings.config_options.query` with the body
//! verbatim; the field's choices are storage's to resolve.

use nv_stx_errors::err;
use nv_stx_mgmt_api::dispatch::{
    self, DispatchRequest, DispatchResponse, PathParam, ScopeKind, ScopeRef,
};
use nv_stx_types::id::BindingId;

use crate::security_profile::{
    Forwarded, MetadataForward, caller_of, outcome_unknown, refuse, unknown,
};

/// The inner operation CP-019 serves for CP-023.
pub const INNER_OPERATION: &str = "metadata.plugin_bindings.create";

/// The route's operation (SEAM-17 registry row).
pub const OPERATION: &str = "namespaces.buckets.plugin_bindings.create";

/// The `(tenant, namespace)` a `[tenant, namespace, bucket]` chain names, or `None` for any other chain.
fn target_of(chain: &[ScopeRef]) -> Option<([u8; 16], [u8; 16])> {
    let [t, n, b] = chain else { return None };
    if t.kind != ScopeKind::Tenant as i32
        || n.kind != ScopeKind::Namespace as i32
        || b.kind != ScopeKind::Bucket as i32
    {
        return None;
    }
    let id = |s: &ScopeRef| {
        <[u8; 16]>::try_from(s.id.as_slice())
            .ok()
            .filter(|i| *i != [0; 16])
    };
    id(b)?;
    Some((id(t)?, id(n)?))
}

/// The public answer to CP-019's (module docs).
fn answer(
    r: DispatchResponse,
    target: &([u8; 16], [u8; 16]),
    id: &[u8; 16],
    key_fingerprint: &[u8; 8],
) -> DispatchResponse {
    answer_with(201, r, target, id, key_fingerprint)
}

/// [`answer`] for a route whose success is `success` (201 for a create, 200 for an enable or disable).
fn answer_with(
    success: u32,
    r: DispatchResponse,
    target: &([u8; 16], [u8; 16]),
    id: &[u8; 16],
    key_fingerprint: &[u8; 8],
) -> DispatchResponse {
    if r.status != success && !(200..300).contains(&r.status) {
        if outcome_unknown(&r) {
            tracing::warn!(
                "cp-023: CP-019's binding commit outcome is unknown; answered as outcome unknown"
            );
            return unknown(id, key_fingerprint);
        }
        return r;
    }
    // SEAM-17 INV-MGT-12: the write's T1 audit row, in this namespace, committed with it, under the route's own success
    // status; anything else is not a success
    if r.status != success
        || r.etag_revision.is_none()
        || dispatch::check_route_audit(&r, &target.0, &target.1).is_err()
    {
        tracing::error!(
            status = r.status,
            "cp-023: CP-019 answered success without the binding's ETag or this namespace's T1 audit reference"
        );
        return unknown(id, key_fingerprint);
    }
    r
}

/// Handles one binding create (module docs). `request` is the route's dispatch as the agent sent it.
pub fn create(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        // decode_request refuses it first; never reached
        return DispatchResponse {
            status: 400,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
    };
    let (Some(target), Some((principal, fp))) =
        (target_of(&request.target_chain), caller_of(request))
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-62: only a principal of the bucket's own tenant can own it; anyone else sees an absent bucket
    let home = matches!(
        principal.home,
        nv_stx_types::principal::PrincipalHome::Tenant(t) if *t.as_bytes() == target.0
    );
    if !home {
        tracing::info!("cp-023: binding create refused: the caller is not of the bucket's tenant");
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    }
    if request.if_match.is_some() {
        return refuse(err::ERR_REVISION_CONFLICT, &id);
    }
    // The SEAM-16 §3.19.5 inner hop: fields 4, 9 and 14 copied as-is (the agent checks them byte for byte), field 3
    // unset (the provider adds no authority), the body verbatim (storage parses it)
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: INNER_OPERATION.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        if_match: None,
        idempotency: request.idempotency.clone(),
        body: request.body.clone(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) => answer(r, &target, &id, &fp),
        Forwarded::NotSent => {
            tracing::warn!("cp-023: binding create not forwarded; nothing committed");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
        Forwarded::Unknown => {
            tracing::warn!("cp-023: binding create forwarded with no answer; outcome unknown");
            unknown(&id, &fp)
        }
    }
}

/// (S2.7 task 3 slice 3) The enable route's operation (SEAM-17 registry row).
pub const ENABLE_OPERATION: &str = "namespaces.buckets.plugin_bindings.enable";
/// (S2.7 task 3 slice 3) The disable route's operation (SEAM-17 registry row).
pub const DISABLE_OPERATION: &str = "namespaces.buckets.plugin_bindings.disable";

/// (S2.7 task 3 slice 4) The config read's operation (SEAM-17 registry row).
pub const CONFIG_GET_OPERATION: &str = "namespaces.buckets.plugin_bindings.config.get";
/// (S2.7 task 3 slice 4) The config change's operation (SEAM-17 registry row).
pub const CONFIG_UPDATE_OPERATION: &str = "namespaces.buckets.plugin_bindings.config.update";
/// (S2.7 task 3 slice 4) The inner operation CP-019 serves for the config read.
pub const INNER_CONFIG_GET: &str = "metadata.plugin_bindings.config.get";
/// (S2.9 G3) The config options query's operation (SEAM-17 registry row).
pub const CONFIG_OPTIONS_OPERATION: &str =
    "namespaces.buckets.plugin_bindings.config_options.query";
/// (S2.9 G3) The inner operation storage serves for the config options query.
pub const INNER_CONFIG_OPTIONS: &str = "metadata.plugin_bindings.config_options.query";
/// (S2.9 G3) The options route's second path parameter, as the agent names it in field 6.
pub const FIELD_ID: &str = "field_id";

/// Which of the binding's keyed routes a dispatch is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verb {
    Enable,
    Disable,
    /// (S2.7 task 3 slice 4) `PATCH …/config`: the one keyed route that carries an `If-Match`.
    ConfigUpdate,
}

impl Verb {
    /// The inner operation CP-019 serves for CP-023.
    #[must_use]
    pub fn inner_operation(self) -> &'static str {
        match self {
            Self::Enable => "metadata.plugin_bindings.enable",
            Self::Disable => "metadata.plugin_bindings.disable",
            Self::ConfigUpdate => "metadata.plugin_bindings.config.update",
        }
    }
}

/// (S2.7 task 3 slice 3) The change routes' path parameter, as the agent names it in field 6.
pub const PLUGIN_BINDING_ID: &str = "plugin_binding_id";

/// The binding a change request's field 6 names: exactly one entry, [`PLUGIN_BINDING_ID`], whose text parses to a
/// `BindingId` and is that ID's canonical text; `None` otherwise (never trusted as the agent checked it).
fn binding_of(path_params: &[PathParam]) -> Option<BindingId> {
    let [p] = path_params else { return None };
    if p.name != PLUGIN_BINDING_ID {
        return None;
    }
    let id = BindingId::parse_text(&p.value).ok()?;
    (id.to_text() == p.value).then_some(id)
}

/// (S2.7 task 3 slice 3) Handles one binding enable or disable, the way [`create`] handles a create: the chain is
/// `[tenant, namespace, bucket]` and field 6 names the binding (a malformed or missing one is the concealed not-found),
/// the caller a principal of the target's own tenant (anyone else is the concealed not-found and nothing is forwarded),
/// no `If-Match`; the inner `metadata.plugin_bindings.enable` or `.disable` carries fields 4, 9 and 14, the binding's
/// canonical field 6 and the body verbatim. CP-019's 200 is answered when it carries the binding's ETag and this
/// namespace's T1 audit reference; otherwise as [`create`].
pub fn change(
    request: &DispatchRequest,
    forward: &dyn MetadataForward,
    verb: Verb,
) -> DispatchResponse {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        // decode_request refuses it first; never reached
        return DispatchResponse {
            status: 400,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
    };
    let (Some(target), Some((principal, fp))) =
        (target_of(&request.target_chain), caller_of(request))
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-15: the binding is looked up only under the chain's bucket, and a malformed ID names no binding
    let Some(binding) = binding_of(&request.path_params) else {
        tracing::info!(
            ?verb,
            "cp-023: binding change refused: field 6 names no well-formed plugin binding"
        );
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    };
    // SEAM-14 INV-AUZ-62: only a principal of the bucket's own tenant can own it; anyone else sees an absent binding
    let home = matches!(
        principal.home,
        nv_stx_types::principal::PrincipalHome::Tenant(t) if *t.as_bytes() == target.0
    );
    if !home {
        tracing::info!(
            ?verb,
            "cp-023: binding change refused: the caller is not of the bucket's tenant"
        );
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    }
    // (slice 4) the config change carries its If-Match (428 without it, SEAM-17 INV-MGT-11); the enable and disable
    // take none
    let if_match = match (verb, request.if_match) {
        (Verb::ConfigUpdate, None) => return refuse(err::ERR_PRECONDITION_REQUIRED, &id),
        (Verb::ConfigUpdate, m) => m,
        (_, Some(_)) => return refuse(err::ERR_REVISION_CONFLICT, &id),
        (_, None) => None,
    };
    // The SEAM-16 §3.19.5 inner hop, as for create
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: verb.inner_operation().to_owned(),
        target_chain: request.target_chain.clone(),
        path_params: vec![PathParam {
            name: PLUGIN_BINDING_ID.to_owned(),
            value: binding.to_text(),
        }],
        principal: request.principal.clone(),
        if_match,
        idempotency: request.idempotency.clone(),
        body: request.body.clone(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) => answer_with(200, r, &target, &id, &fp),
        Forwarded::NotSent => {
            tracing::warn!(
                ?verb,
                "cp-023: binding change not forwarded; nothing committed"
            );
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
        Forwarded::Unknown => {
            tracing::warn!(
                ?verb,
                "cp-023: binding change forwarded with no answer; outcome unknown"
            );
            unknown(&id, &fp)
        }
    }
}

/// The read route's operation (SEAM-17 registry row): `GET …/plugin-bindings/{plugin_binding_id}` (ADMIN §5 L167).
pub const GET_OPERATION: &str = "namespaces.buckets.plugin_bindings.get";

/// The inner operation CP-019 serves for the read.
pub const INNER_GET_OPERATION: &str = "metadata.plugin_bindings.get";

/// A read's caller (fields 3, 4 and 14 as the agent fills them on every cluster route): a principal at cluster
/// authority, verified at a principal state generation. A read carries no idempotency binding, so none is asked for.
fn reader_of(request: &DispatchRequest) -> Option<nv_stx_types::principal::PrincipalContext> {
    use nv_stx_types::principal::AuthorityScope;
    let authority = request.authority.as_ref()?.to_domain()?;
    let principal = request.principal.as_ref()?.to_domain()?;
    (matches!(authority, AuthorityScope::Cluster(_))
        && principal.authority == authority
        && request.principal_state_generation != 0)
        .then_some(principal)
}

/// The owner's read of one binding, the way [`change`] judges a change: the chain is `[tenant, namespace, bucket]`
/// (else malformed), field 6 names the binding (a malformed or missing one is the concealed not-found), the caller is a
/// principal of the target's own tenant (anyone else is the concealed not-found, nothing forwarded), no `If-Match`.
/// The inner `metadata.plugin_bindings.get` carries fields 4, 9 and 14 as sent, the binding's canonical field 6 and no
/// body; CP-019 decides the owner in its read. Its 200 is answered when it carries the generation as ETag and a view
/// of the asked binding; any other 2xx is `ERR_INTERNAL`; a refusal passes through; a forward that was not sent or
/// not answered is `ERR_DEPENDENCY_UNAVAILABLE` (a read wrote nothing: retry), never outcome unknown.
pub fn get(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        // decode_request refuses it first; never reached
        return DispatchResponse {
            status: 400,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
    };
    let (Some(target), Some(principal)) = (target_of(&request.target_chain), reader_of(request))
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-15: the binding is looked up only under the chain's bucket, and a malformed ID names no binding
    let Some(binding) = binding_of(&request.path_params) else {
        tracing::info!("cp-023: binding read refused: field 6 names no well-formed plugin binding");
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    };
    // SEAM-14 INV-AUZ-62: only a principal of the bucket's own tenant can own it; anyone else sees an absent binding
    let home = matches!(
        principal.home,
        nv_stx_types::principal::PrincipalHome::Tenant(t) if *t.as_bytes() == target.0
    );
    if !home {
        tracing::info!("cp-023: binding read refused: the caller is not of the bucket's tenant");
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    }
    if request.if_match.is_some() {
        return refuse(err::ERR_REVISION_CONFLICT, &id);
    }
    // The SEAM-16 §3.19.5 inner hop, as for a change; a read has no body
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: INNER_GET_OPERATION.to_owned(),
        target_chain: request.target_chain.clone(),
        path_params: vec![PathParam {
            name: PLUGIN_BINDING_ID.to_owned(),
            value: binding.to_text(),
        }],
        principal: request.principal.clone(),
        if_match: None,
        idempotency: request.idempotency.clone(),
        body: Vec::new(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) if (200..300).contains(&r.status) => {
            // the view is of the asked binding, at the generation the ETag carries
            let names_it = serde_json::from_slice::<serde_json::Value>(&r.body).is_ok_and(|v| {
                v.get("binding_id").and_then(serde_json::Value::as_str)
                    == Some(binding.to_text().as_str())
                    && v.get("generation").and_then(serde_json::Value::as_str)
                        == r.etag_revision.map(|g| g.to_string()).as_deref()
            });
            if r.status != 200 || r.etag_revision.is_none() || !names_it {
                tracing::error!(
                    status = r.status,
                    "cp-023: CP-019's binding read answered success without the asked binding's view and ETag"
                );
                return refuse(err::ERR_INTERNAL, &id);
            }
            r
        }
        Forwarded::Answered(r) => r,
        // a read wrote nothing whatever became of it: retry
        Forwarded::NotSent | Forwarded::Unknown => {
            tracing::warn!("cp-023: binding read not answered; nothing was written");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
    }
}

/// (S2.7 task 3 slice 4) Handles the owner's `GET …/plugin-bindings/{plugin_binding_id}/config`, a read: the chain is
/// `[tenant, namespace, bucket]` and the dispatch carries fields 3, 4 and 14 (malformed otherwise), field 6 names the
/// binding (a malformed or missing one is the concealed not-found), the caller is a principal of the target's own
/// tenant (anyone else is the concealed not-found), no `If-Match` (412). The inner `metadata.plugin_bindings.config.get`
/// carries fields 4 and 14, no field 9, and the binding's canonical field 6, and nothing is forwarded for a refusal.
/// CP-019's 200 is answered when it carries the configuration's ETag; a read wrote nothing, so an unanswered forward is
/// `ERR_DEPENDENCY_UNAVAILABLE`.
pub fn config_get(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        // decode_request refuses it first; never reached
        return DispatchResponse {
            status: 400,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
    };
    let (Some(target), Some(principal)) = (target_of(&request.target_chain), reader_of(request))
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-15: the binding is looked up only under the chain's bucket, and a malformed ID names no binding
    let Some(binding) = binding_of(&request.path_params) else {
        tracing::info!(
            "cp-023: binding config read refused: field 6 names no well-formed plugin binding"
        );
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    };
    // SEAM-14 INV-AUZ-62: only a principal of the bucket's own tenant can own it; anyone else sees an absent binding
    let home = matches!(
        principal.home,
        nv_stx_types::principal::PrincipalHome::Tenant(t) if *t.as_bytes() == target.0
    );
    if !home {
        tracing::info!(
            "cp-023: binding config read refused: the caller is not of the bucket's tenant"
        );
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    }
    if request.if_match.is_some() {
        return refuse(err::ERR_REVISION_CONFLICT, &id);
    }
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: INNER_CONFIG_GET.to_owned(),
        target_chain: request.target_chain.clone(),
        path_params: vec![PathParam {
            name: PLUGIN_BINDING_ID.to_owned(),
            value: binding.to_text(),
        }],
        principal: request.principal.clone(),
        if_match: None,
        idempotency: None,
        body: Vec::new(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) if r.status == 200 && r.etag_revision.is_none() => {
            tracing::error!("cp-023: CP-019's binding config view has no revision");
            refuse(err::ERR_INTERNAL, &id)
        }
        Forwarded::Answered(r) => r,
        // a read wrote nothing whatever became of it: retry
        Forwarded::NotSent | Forwarded::Unknown => refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id),
    }
}

/// (S2.9 G3) Handles the owner's `POST …/plugin-bindings/{plugin_binding_id}/config-options/{field_id}/queries`, a read,
/// as [`config_get`] handles the config read: the chain is `[tenant, namespace, bucket]` and the dispatch carries fields
/// 3, 4 and 14 (malformed otherwise), field 6 names the binding then the field (a malformed or missing binding, or no
/// field, is the concealed not-found), the caller is a principal of the target's own tenant (anyone else is the
/// concealed not-found), no `If-Match` (412). The inner `metadata.plugin_bindings.config_options.query` carries fields 4
/// and 14, no field 9, the binding's canonical text and the field as sent (storage checks its bounds and the pinned
/// descriptor), and the body verbatim; nothing is forwarded for a refusal. Storage's answer passes through (a read
/// carries no ETag); a read wrote nothing, so an unanswered forward is `ERR_DEPENDENCY_UNAVAILABLE`.
pub fn config_options(
    request: &DispatchRequest,
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        // decode_request refuses it first; never reached
        return DispatchResponse {
            status: 400,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
    };
    let (Some(target), Some(principal)) = (target_of(&request.target_chain), reader_of(request))
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-15: the binding is looked up only under the chain's bucket, and a malformed ID names no binding
    let named = match request.path_params.as_slice() {
        [b, f] if f.name == FIELD_ID && !f.value.is_empty() => {
            binding_of(std::slice::from_ref(b)).map(|bd| (bd, f.value.clone()))
        }
        _ => None,
    };
    let Some((binding, field)) = named else {
        tracing::info!(
            "cp-023: binding config options refused: field 6 names no well-formed plugin binding and field"
        );
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    };
    // SEAM-14 INV-AUZ-62: only a principal of the bucket's own tenant can own it; anyone else sees an absent binding
    let home = matches!(
        principal.home,
        nv_stx_types::principal::PrincipalHome::Tenant(t) if *t.as_bytes() == target.0
    );
    if !home {
        tracing::info!(
            "cp-023: binding config options refused: the caller is not of the bucket's tenant"
        );
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    }
    if request.if_match.is_some() {
        return refuse(err::ERR_REVISION_CONFLICT, &id);
    }
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: INNER_CONFIG_OPTIONS.to_owned(),
        target_chain: request.target_chain.clone(),
        path_params: vec![
            PathParam {
                name: PLUGIN_BINDING_ID.to_owned(),
                value: binding.to_text(),
            },
            PathParam {
                name: FIELD_ID.to_owned(),
                value: field,
            },
        ],
        principal: request.principal.clone(),
        if_match: None,
        idempotency: None,
        body: request.body.clone(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) => r,
        // a read wrote nothing whatever became of it: retry
        Forwarded::NotSent | Forwarded::Unknown => {
            tracing::warn!("cp-023: binding config options not answered; nothing was written");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
    }
}

/// The problem code a refusal carries, for tests.
#[cfg(test)]
fn code_of(r: &DispatchResponse) -> Option<String> {
    serde_json::from_slice::<serde_json::Value>(&r.body)
        .ok()?
        .get("code")?
        .as_str()
        .map(str::to_owned)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    const RID: [u8; 16] = [0x41; 16];
    const TENANT: [u8; 16] = [0x61; 16];
    const OTHER_TENANT: [u8; 16] = [0x62; 16];
    const NS: [u8; 16] = [0x81; 16];
    const BK: [u8; 16] = [0x91; 16];
    const CLUSTER: [u8; 16] = [0x0c; 16];
    const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];
    const BODY: &str = r#"{"installation_id":"in_00000000000000000000000000","release_digest":"sha256:00","subscriptions":[]}"#;

    fn cluster() -> dispatch::AuthorityScope {
        dispatch::AuthorityScope {
            kind: dispatch::AuthorityKind::Cluster as i32,
            id: CLUSTER.to_vec(),
        }
    }

    /// The caller as the agent fills field 4; `home` all zero stands for a system principal (empty home).
    fn principal(home: [u8; 16]) -> dispatch::PrincipalContext {
        dispatch::PrincipalContext {
            principal_id: vec![0x5a; 16],
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: if home == [0; 16] {
                Vec::new()
            } else {
                home.to_vec()
            },
            credential_id: vec![0x6c; 16],
            credential_generation: 3,
            authority: Some(cluster()),
        }
    }

    fn chain(tenant: [u8; 16]) -> Vec<ScopeRef> {
        vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: tenant.to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: NS.to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Bucket as i32,
                id: BK.to_vec(),
            },
        ]
    }

    fn request(home: [u8; 16], tenant: [u8; 16]) -> DispatchRequest {
        DispatchRequest {
            request_id: RID.to_vec(),
            operation: OPERATION.into(),
            target_chain: chain(tenant),
            body: BODY.as_bytes().to_vec(),
            deadline_unix_ms: 1_800_000_002_000,
            authority: Some(cluster()),
            principal: Some(principal(home)),
            idempotency: Some(dispatch::IdempotencyBinding {
                key_fingerprint: FP.to_vec(),
                binding_digest: vec![0xd1; 32],
                actor_key_digest: vec![0xa7; 32],
            }),
            principal_state_generation: 7,
            ..DispatchRequest::default()
        }
    }

    fn t1(tenant: [u8; 16]) -> Vec<u8> {
        use nv_stx_telemetry::audit::proto::{
            AuditRef, AuditStreamRef, OutboxPosition, ScopeKind as Tel, StreamKind, TelemetryScope,
            audit_ref::Position,
        };
        prost::Message::encode_to_vec(&AuditRef {
            stream: Some(AuditStreamRef {
                scope: Some(TelemetryScope {
                    kind: Tel::Namespace as i32,
                    node_id: Vec::new(),
                    tenant_id: tenant.to_vec(),
                    namespace_id: NS.to_vec(),
                }),
                stream_kind: StreamKind::T1 as i32,
                partition: vec![0, 0],
            }),
            event_id: vec![0xae; 16],
            position: Some(Position::Outbox(OutboxPosition {
                partition: 0,
                commit_order: 9,
            })),
        })
    }

    /// A forward that records what it was sent and answers `answer`.
    struct Fwd {
        sent: RefCell<Vec<DispatchRequest>>,
        answer: Option<DispatchResponse>,
    }

    impl MetadataForward for Fwd {
        fn forward(&self, inner: &DispatchRequest) -> Forwarded {
            self.sent.borrow_mut().push(inner.clone());
            self.answer
                .clone()
                .map_or(Forwarded::Unknown, Forwarded::Answered)
        }
    }

    fn created(tenant: [u8; 16]) -> DispatchResponse {
        DispatchResponse {
            status: 201,
            body: br#"{"binding_id":"bd_x","generation":"1"}"#.to_vec(),
            etag_revision: Some(1),
            audit_ref: t1(tenant),
        }
    }

    /// ALLOW: a principal of the bucket's own tenant is forwarded once, with the body verbatim, the inner operation,
    /// no If-Match and no authority; CP-019's 201 with this namespace's T1 reference is answered as it is.
    #[test]
    fn the_buckets_tenant_is_forwarded_and_answered() {
        let fwd = Fwd {
            sent: RefCell::new(vec![]),
            answer: Some(created(TENANT)),
        };
        let r = create(&request(TENANT, TENANT), &fwd);
        assert_eq!(r.status, 201, "{:?}", code_of(&r));
        assert_eq!(r.etag_revision, Some(1));
        let sent = fwd.sent.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].operation, INNER_OPERATION);
        assert_eq!(sent[0].body, BODY.as_bytes());
        assert!(sent[0].authority.is_none() && sent[0].if_match.is_none());
        assert_eq!(sent[0].target_chain, chain(TENANT));
    }

    /// DENY (tenancy): a principal of another tenant naming this tenant's bucket is the concealed not-found, and
    /// nothing is forwarded; so is a system principal (no home tenant).
    #[test]
    fn another_tenants_principal_is_concealed_and_nothing_is_forwarded() {
        for home in [OTHER_TENANT, [0; 16]] {
            let fwd = Fwd {
                sent: RefCell::new(vec![]),
                answer: Some(created(TENANT)),
            };
            let r = create(&request(home, TENANT), &fwd);
            assert_eq!(r.status, 404);
            assert!(fwd.sent.borrow().is_empty());
        }
    }

    /// DENY: an If-Match, a chain that is not `[tenant, namespace, bucket]` and a 201 without this namespace's T1
    /// reference (another tenant's stream) are refused; the first two forward nothing.
    #[test]
    fn if_match_a_short_chain_and_a_foreign_audit_ref_are_refused() {
        let fwd = Fwd {
            sent: RefCell::new(vec![]),
            answer: Some(created(TENANT)),
        };
        let mut r = request(TENANT, TENANT);
        r.if_match = Some(1);
        assert_eq!(create(&r, &fwd).status, 412);
        let mut r = request(TENANT, TENANT);
        r.target_chain.pop();
        assert_eq!(create(&r, &fwd).status, 400);
        assert!(fwd.sent.borrow().is_empty());
        let foreign = Fwd {
            sent: RefCell::new(vec![]),
            answer: Some(created(OTHER_TENANT)),
        };
        let a = create(&request(TENANT, TENANT), &foreign);
        assert_ne!(a.status, 201);
        assert_eq!(code_of(&a).as_deref(), Some("outcome_unknown"));
    }

    /// The binding the change requests name, as text.
    fn bd() -> String {
        BindingId::from_bytes([0xbd; 16]).unwrap().to_text()
    }

    fn param(name: &str, value: &str) -> PathParam {
        PathParam {
            name: name.into(),
            value: value.into(),
        }
    }

    /// A change route's dispatch: the bucket chain, the plugin binding as field 6, the change's operation and body.
    fn change_request(home: [u8; 16], tenant: [u8; 16], verb: Verb) -> DispatchRequest {
        let mut r = request(home, tenant);
        r.path_params = vec![param(PLUGIN_BINDING_ID, &bd())];
        let (op, body) = match verb {
            Verb::Enable => (ENABLE_OPERATION, &b""[..]),
            Verb::Disable => (DISABLE_OPERATION, &br#"{"teardown":"drain"}"#[..]),
            Verb::ConfigUpdate => (CONFIG_UPDATE_OPERATION, PATCH_BODY),
        };
        r.operation = op.into();
        r.body = body.to_vec();
        r
    }

    fn changed(tenant: [u8; 16]) -> DispatchResponse {
        DispatchResponse {
            status: 200,
            body: br#"{"binding_id":"bd_x","generation":"2"}"#.to_vec(),
            etag_revision: Some(2),
            audit_ref: t1(tenant),
        }
    }

    /// S2.7 task 3 slice 3, ALLOW: a principal of the bucket's own tenant is forwarded once per change, with the inner
    /// operation, the `[tenant, namespace, bucket]` chain, the binding's canonical field 6 and the body verbatim, no
    /// If-Match and no authority; CP-019's 200 with this namespace's T1 reference is answered as it is.
    #[test]
    fn s27c_the_buckets_tenant_change_is_forwarded_and_answered() {
        for verb in [Verb::Enable, Verb::Disable] {
            let fwd = Fwd {
                sent: RefCell::new(vec![]),
                answer: Some(changed(TENANT)),
            };
            let req = change_request(TENANT, TENANT, verb);
            let r = change(&req, &fwd, verb);
            assert_eq!(r.status, 200, "{verb:?} {:?}", code_of(&r));
            assert_eq!(r.etag_revision, Some(2));
            let sent = fwd.sent.borrow();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].operation, verb.inner_operation());
            assert_eq!(sent[0].body, req.body);
            assert_eq!(sent[0].target_chain, req.target_chain);
            assert_eq!(sent[0].target_chain.len(), 3);
            assert_eq!(sent[0].path_params, [param(PLUGIN_BINDING_ID, &bd())]);
            assert!(sent[0].authority.is_none() && sent[0].if_match.is_none());
        }
    }

    /// S2.7 task 3 slice 3, DENY (tenancy): another tenant's principal and a system principal are the concealed 404
    /// and nothing is forwarded; an If-Match is 412, a chain other than `[tenant, namespace, bucket]` is malformed, and
    /// a field 6 that names no well-formed binding (missing, another name, another kind's ID, a non-canonical or
    /// unparseable text, two entries) is the concealed 404, each forwarding nothing; a 200 carrying another tenant's T1
    /// stream, and a 201 (not the route's success), are outcome unknown.
    #[test]
    fn s27c_another_tenant_a_bad_chain_or_a_foreign_answer_is_refused() {
        for verb in [Verb::Enable, Verb::Disable] {
            let fwd = Fwd {
                sent: RefCell::new(vec![]),
                answer: Some(changed(TENANT)),
            };
            for home in [OTHER_TENANT, [0; 16]] {
                assert_eq!(
                    change(&change_request(home, TENANT, verb), &fwd, verb).status,
                    404
                );
            }
            let mut r = change_request(TENANT, TENANT, verb);
            r.if_match = Some(1);
            assert_eq!(change(&r, &fwd, verb).status, 412);
            let mut r = change_request(TENANT, TENANT, verb);
            r.target_chain.pop();
            assert_eq!(change(&r, &fwd, verb).status, 400);
            // a fourth scope (kind 4, System under nv-stx3's R21) is no chain this route takes
            let mut r = change_request(TENANT, TENANT, verb);
            r.target_chain.push(ScopeRef {
                kind: 4,
                id: vec![0xbd; 16],
            });
            assert_eq!(change(&r, &fwd, verb).status, 400);
            let upper = bd().to_uppercase().replacen("BD_", "bd_", 1);
            assert_ne!(upper, bd(), "the non-canonical case must differ");
            for params in [
                vec![],
                vec![param("binding_id", &bd())],
                vec![param(PLUGIN_BINDING_ID, &bd().replacen("bd_", "cb_", 1))],
                vec![param(PLUGIN_BINDING_ID, "bd_zzzzzzzzzzzzzzzzzzzzzzzzzz")],
                vec![param(PLUGIN_BINDING_ID, &upper)],
                vec![param(PLUGIN_BINDING_ID, "bd_0")],
                vec![
                    param(PLUGIN_BINDING_ID, &bd()),
                    param(PLUGIN_BINDING_ID, &bd()),
                ],
            ] {
                let mut r = change_request(TENANT, TENANT, verb);
                r.path_params = params;
                let a = change(&r, &fwd, verb);
                assert_eq!(
                    (a.status, code_of(&a).as_deref()),
                    (404, Some("not_found")),
                    "{verb:?} {:?}",
                    r.path_params
                );
            }
            assert!(fwd.sent.borrow().is_empty(), "{verb:?}");
            for answer in [
                changed(OTHER_TENANT),
                DispatchResponse {
                    status: 201,
                    ..changed(TENANT)
                },
            ] {
                let f = Fwd {
                    sent: RefCell::new(vec![]),
                    answer: Some(answer),
                };
                let a = change(&change_request(TENANT, TENANT, verb), &f, verb);
                assert_eq!(code_of(&a).as_deref(), Some("outcome_unknown"), "{verb:?}");
            }
        }
    }

    /// The read route's dispatch: the bucket chain, the plugin binding as field 6, no idempotency binding, no body.
    fn read_request(home: [u8; 16], tenant: [u8; 16]) -> DispatchRequest {
        let mut r = request(home, tenant);
        r.operation = GET_OPERATION.into();
        r.path_params = vec![param(PLUGIN_BINDING_ID, &bd())];
        r.idempotency = None;
        r.body = Vec::new();
        r
    }

    /// CP-019's view of the asked binding at generation 2, ETag 2, no audit reference (a read).
    fn view() -> DispatchResponse {
        DispatchResponse {
            status: 200,
            body: format!(
                r#"{{"binding_id":"{}","generation":"2","desired_state":"enabled","effective_state":"active","release_digest":"sha256:{}","subscriptions":[{{"hook":"put.admit","mode":"sync","required":true,"deadline_ms":5000}}]}}"#,
                bd(),
                "d1".repeat(32)
            )
            .into_bytes(),
            etag_revision: Some(2),
            audit_ref: Vec::new(),
        }
    }

    /// S2.7 binding read, ALLOW: a principal of the bucket's own tenant is forwarded once, with the inner
    /// `metadata.plugin_bindings.get`, the `[tenant, namespace, bucket]` chain, the binding's canonical field 6, fields 4
    /// and 14 as sent, no body, If-Match or authority; CP-019's 200 with the asked binding's view and its ETag is
    /// answered as it is (no audit reference: a read).
    #[test]
    fn s27g_the_buckets_tenant_read_is_forwarded_and_answered() {
        let fwd = Fwd {
            sent: RefCell::new(vec![]),
            answer: Some(view()),
        };
        let req = read_request(TENANT, TENANT);
        let r = get(&req, &fwd);
        assert_eq!(r, view(), "{:?}", code_of(&r));
        let sent = fwd.sent.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].operation, INNER_GET_OPERATION);
        assert_eq!(sent[0].target_chain, req.target_chain);
        assert_eq!(sent[0].path_params, [param(PLUGIN_BINDING_ID, &bd())]);
        assert_eq!(sent[0].principal, req.principal);
        assert_eq!(sent[0].principal_state_generation, 7);
        assert!(sent[0].body.is_empty() && sent[0].idempotency.is_none());
        assert!(sent[0].authority.is_none() && sent[0].if_match.is_none());
    }

    /// S2.7 binding read, DENY (tenancy): another tenant's principal and a system principal get the concealed 404 with
    /// nothing forwarded, the same body as a malformed field 6 and as CP-019's own concealed answer (a non-owner, another
    /// namespace or bucket, an unknown binding) passed through; a chain other than `[tenant, namespace, bucket]` and a
    /// read without field 14 are malformed, an If-Match is 412, each forwarding nothing. A success that is not the asked
    /// binding's view at its ETag (another binding, no ETag, a 201) is `ERR_INTERNAL`, never passed on; an unanswered
    /// read is 503, never outcome unknown.
    #[test]
    fn s27g_another_tenant_or_a_foreign_binding_reads_as_one_concealed_404() {
        let fwd = Fwd {
            sent: RefCell::new(vec![]),
            answer: Some(view()),
        };
        let mut bodies = Vec::new();
        for home in [OTHER_TENANT, [0; 16]] {
            let a = get(&read_request(home, TENANT), &fwd);
            assert_eq!(a.status, 404);
            bodies.push(a.body);
        }
        let mut bad = read_request(TENANT, TENANT);
        bad.path_params = vec![param(PLUGIN_BINDING_ID, "bd_zzzzzzzzzzzzzzzzzzzzzzzzzz")];
        bodies.push(get(&bad, &fwd).body);
        let mut short = read_request(TENANT, TENANT);
        short.target_chain.pop();
        assert_eq!(get(&short, &fwd).status, 400);
        let mut unverified = read_request(TENANT, TENANT);
        unverified.principal_state_generation = 0;
        assert_eq!(get(&unverified, &fwd).status, 400);
        let mut matched = read_request(TENANT, TENANT);
        matched.if_match = Some(1);
        assert_eq!(get(&matched, &fwd).status, 412);
        assert!(fwd.sent.borrow().is_empty());
        // CP-019's concealed answer for the owner check or an unknown binding, passed through unchanged
        let cp019 = Fwd {
            sent: RefCell::new(vec![]),
            answer: Some(refuse(err::ERR_CONCEALED_NOT_FOUND, &RID)),
        };
        bodies.push(get(&read_request(TENANT, TENANT), &cp019).body);
        assert!(
            bodies.windows(2).all(|w| w[0] == w[1]),
            "one concealed body"
        );
        let other = BindingId::from_bytes([0xbe; 16]).unwrap().to_text();
        for answer in [
            DispatchResponse {
                body: String::from_utf8(view().body)
                    .unwrap()
                    .replace(&bd(), &other)
                    .into_bytes(),
                ..view()
            },
            DispatchResponse {
                etag_revision: None,
                ..view()
            },
            DispatchResponse {
                etag_revision: Some(3),
                ..view()
            },
            DispatchResponse {
                status: 201,
                ..view()
            },
        ] {
            let f = Fwd {
                sent: RefCell::new(vec![]),
                answer: Some(answer),
            };
            let a = get(&read_request(TENANT, TENANT), &f);
            assert_eq!(a.status, 500, "{:?}", code_of(&a));
        }
        let silent = Fwd {
            sent: RefCell::new(vec![]),
            answer: None,
        };
        assert_eq!(get(&read_request(TENANT, TENANT), &silent).status, 503);
    }

    /// A config PATCH body, carried verbatim (storage parses it).
    const PATCH_BODY: &[u8] =
        br#"{"schema_digest":"sha256:5c5c","changes":[{"op":"unset","path":"/mode"}]}"#;

    /// The config read as the agent dispatches it: the bucket chain, the binding as field 6, fields 3, 4 and 14 and no
    /// field 9 (a read has no key).
    fn get_request(home: [u8; 16], tenant: [u8; 16]) -> DispatchRequest {
        let mut r = request(home, tenant);
        r.operation = CONFIG_GET_OPERATION.into();
        r.path_params = vec![param(PLUGIN_BINDING_ID, &bd())];
        r.idempotency = None;
        r.body = Vec::new();
        r
    }

    fn config_view() -> DispatchResponse {
        DispatchResponse {
            status: 200,
            body: br#"{"revision":"3","schema_digest":"sha256:5c","values":{}}"#.to_vec(),
            etag_revision: Some(3),
            audit_ref: Vec::new(),
        }
    }

    /// S2.7 task 3 slice 4, ALLOW: the owner's config read is forwarded once as `metadata.plugin_bindings.config.get`
    /// with the bucket chain, the binding's canonical field 6, fields 4 and 14, no key, no If-Match and no body, and
    /// CP-019's 200 is answered as it is; the owner's PATCH is forwarded once as `.config.update` with its If-Match, its
    /// key and the body verbatim, and CP-019's 200 with this namespace's T1 reference is answered.
    #[test]
    fn s27g_the_owners_config_routes_are_forwarded_and_answered() {
        let fwd = Fwd {
            sent: RefCell::new(vec![]),
            answer: Some(config_view()),
        };
        let r = config_get(&get_request(TENANT, TENANT), &fwd);
        assert_eq!(r.status, 200, "{:?}", code_of(&r));
        assert_eq!(r.etag_revision, Some(3));
        let sent = fwd.sent.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].operation, INNER_CONFIG_GET);
        assert_eq!(sent[0].target_chain, chain(TENANT));
        assert_eq!(sent[0].path_params, [param(PLUGIN_BINDING_ID, &bd())]);
        assert!(sent[0].idempotency.is_none() && sent[0].if_match.is_none());
        assert!(sent[0].authority.is_none() && sent[0].body.is_empty());
        assert_eq!(sent[0].principal_state_generation, 7);
        let fwd = Fwd {
            sent: RefCell::new(vec![]),
            answer: Some(changed(TENANT)),
        };
        let mut req = change_request(TENANT, TENANT, Verb::ConfigUpdate);
        req.if_match = Some(2);
        let r = change(&req, &fwd, Verb::ConfigUpdate);
        assert_eq!(r.status, 200, "{:?}", code_of(&r));
        let sent = fwd.sent.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].operation, "metadata.plugin_bindings.config.update");
        assert_eq!(sent[0].if_match, Some(2));
        assert_eq!(sent[0].body, PATCH_BODY);
        assert_eq!(sent[0].idempotency, req.idempotency);
        assert_eq!(sent[0].path_params, [param(PLUGIN_BINDING_ID, &bd())]);
    }

    /// S2.7 task 3 slice 4, DENY (tenancy): on the read, another tenant's principal and a system principal are the
    /// concealed 404, a field 6 naming no well-formed binding is the concealed 404, an If-Match is 412 and a dispatch
    /// without field 14 is malformed, each forwarding nothing; a 200 without a revision is not answered as one. On the
    /// PATCH, another tenant's principal is the concealed 404 and a missing If-Match is 428, forwarding nothing; a 200
    /// carrying another tenant's T1 stream is outcome unknown.
    #[test]
    fn s27g_config_routes_refuse_other_tenants_a_bad_binding_and_a_missing_if_match() {
        let fwd = Fwd {
            sent: RefCell::new(vec![]),
            answer: Some(config_view()),
        };
        for home in [OTHER_TENANT, [0; 16]] {
            let a = config_get(&get_request(home, TENANT), &fwd);
            assert_eq!((a.status, code_of(&a).as_deref()), (404, Some("not_found")));
        }
        for params in [
            vec![],
            vec![param("binding_id", &bd())],
            vec![param(PLUGIN_BINDING_ID, &bd().replacen("bd_", "cb_", 1))],
            vec![param(PLUGIN_BINDING_ID, "bd_zzzzzzzzzzzzzzzzzzzzzzzzzz")],
        ] {
            let mut r = get_request(TENANT, TENANT);
            r.path_params = params;
            assert_eq!(config_get(&r, &fwd).status, 404, "{:?}", r.path_params);
        }
        let mut r = get_request(TENANT, TENANT);
        r.if_match = Some(3);
        assert_eq!(config_get(&r, &fwd).status, 412);
        let mut r = get_request(TENANT, TENANT);
        r.principal_state_generation = 0;
        assert_eq!(config_get(&r, &fwd).status, 400);
        let mut r = get_request(TENANT, TENANT);
        r.target_chain.pop();
        assert_eq!(config_get(&r, &fwd).status, 400);
        // PATCH: another tenant, and no If-Match
        let mut other = change_request(OTHER_TENANT, TENANT, Verb::ConfigUpdate);
        other.if_match = Some(2);
        assert_eq!(change(&other, &fwd, Verb::ConfigUpdate).status, 404);
        let blind = change_request(TENANT, TENANT, Verb::ConfigUpdate);
        let a = change(&blind, &fwd, Verb::ConfigUpdate);
        assert_eq!(a.status, 428, "{:?}", code_of(&a));
        assert!(fwd.sent.borrow().is_empty());
        // a read answer without its revision
        let bare = Fwd {
            sent: RefCell::new(vec![]),
            answer: Some(DispatchResponse {
                etag_revision: None,
                ..config_view()
            }),
        };
        assert_eq!(config_get(&get_request(TENANT, TENANT), &bare).status, 500);
        // a PATCH answer naming another tenant's stream
        let foreign = Fwd {
            sent: RefCell::new(vec![]),
            answer: Some(changed(OTHER_TENANT)),
        };
        let mut req = change_request(TENANT, TENANT, Verb::ConfigUpdate);
        req.if_match = Some(2);
        let a = change(&req, &foreign, Verb::ConfigUpdate);
        assert_eq!(code_of(&a).as_deref(), Some("outcome_unknown"));
    }

    /// (S2.9 G3) The options query as the agent dispatches it: the bucket chain, the binding then `field` as field 6,
    /// fields 3, 4 and 14, no key, `body`.
    fn options_request(home: [u8; 16], tenant: [u8; 16], field: &str) -> DispatchRequest {
        let mut r = get_request(home, tenant);
        r.operation = CONFIG_OPTIONS_OPERATION.into();
        r.path_params.push(param(FIELD_ID, field));
        r.body = br#"{"search":"obs","page_size":20}"#.to_vec();
        r
    }

    fn options_page() -> DispatchResponse {
        DispatchResponse {
            status: 200,
            body: br#"{"next_cursor":null,"options":[{"available":true,"label":"Enforce","value":"enforce"}]}"#
                .to_vec(),
            etag_revision: None,
            audit_ref: Vec::new(),
        }
    }

    /// S2.9 G3, ALLOW (tenancy): the owner's options query is forwarded once as
    /// `metadata.plugin_bindings.config_options.query` with the bucket chain, the binding's canonical text then the
    /// field as field 6, fields 4 and 14, no key, no If-Match and the body verbatim, and storage's 200 page is answered
    /// as it is; a refusal passes through.
    #[test]
    fn s29_g3_the_owners_options_query_is_forwarded_and_answered() {
        let fwd = Fwd {
            sent: RefCell::new(vec![]),
            answer: Some(options_page()),
        };
        let request = options_request(TENANT, TENANT, "mode");
        let r = config_options(&request, &fwd);
        assert_eq!(r, options_page(), "{:?}", code_of(&r));
        let sent = fwd.sent.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].operation, INNER_CONFIG_OPTIONS);
        assert_eq!(sent[0].target_chain, chain(TENANT));
        assert_eq!(
            sent[0].path_params,
            [param(PLUGIN_BINDING_ID, &bd()), param(FIELD_ID, "mode")]
        );
        assert!(sent[0].idempotency.is_none() && sent[0].if_match.is_none());
        assert!(sent[0].authority.is_none());
        assert_eq!(sent[0].body, request.body);
        assert_eq!(sent[0].principal, request.principal);
        assert_eq!(
            sent[0].principal_state_generation,
            request.principal_state_generation
        );
        drop(sent);
        // storage's refusal passes through
        let refusal = DispatchResponse {
            status: 503,
            body: br#"{"code":"dependency_unavailable"}"#.to_vec(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
        let refused = Fwd {
            sent: RefCell::new(vec![]),
            answer: Some(refusal.clone()),
        };
        assert_eq!(config_options(&request, &refused), refusal);
        // an unanswered read wrote nothing: retry
        let silent = Fwd {
            sent: RefCell::new(vec![]),
            answer: None,
        };
        assert_eq!(config_options(&request, &silent).status, 503);
    }

    /// S2.9 G3, DENY (tenancy): another tenant's principal and a system principal, field 6 naming no well-formed binding
    /// or no field, are the one concealed 404; an If-Match is 412; a missing field 14 or another chain is malformed.
    /// Nothing is forwarded for any of them.
    #[test]
    fn s29_g3_options_queries_refuse_other_tenants_and_bad_params_unforwarded() {
        let fwd = Fwd {
            sent: RefCell::new(vec![]),
            answer: Some(options_page()),
        };
        for home in [OTHER_TENANT, [0; 16]] {
            let a = config_options(&options_request(home, TENANT, "mode"), &fwd);
            assert_eq!((a.status, code_of(&a).as_deref()), (404, Some("not_found")));
        }
        for params in [
            vec![param(PLUGIN_BINDING_ID, &bd())],
            vec![param(PLUGIN_BINDING_ID, &bd()), param(FIELD_ID, "")],
            vec![param(PLUGIN_BINDING_ID, &bd()), param("field", "mode")],
            vec![param(FIELD_ID, "mode"), param(PLUGIN_BINDING_ID, &bd())],
            vec![
                param(PLUGIN_BINDING_ID, &bd().replacen("bd_", "cb_", 1)),
                param(FIELD_ID, "mode"),
            ],
        ] {
            let mut r = options_request(TENANT, TENANT, "mode");
            r.path_params = params;
            assert_eq!(config_options(&r, &fwd).status, 404, "{:?}", r.path_params);
        }
        let mut r = options_request(TENANT, TENANT, "mode");
        r.if_match = Some(3);
        assert_eq!(config_options(&r, &fwd).status, 412);
        let mut r = options_request(TENANT, TENANT, "mode");
        r.principal_state_generation = 0;
        assert_eq!(config_options(&r, &fwd).status, 400);
        let mut r = options_request(TENANT, TENANT, "mode");
        r.target_chain.pop();
        assert_eq!(config_options(&r, &fwd).status, 400);
        assert!(fwd.sent.borrow().is_empty());
    }
}
