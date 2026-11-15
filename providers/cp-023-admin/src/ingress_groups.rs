//! S5.8 slice 1 part F (WP-D4-08 task 1): CP-023's handlers for the two ingress-group reads, SEAM-17 registry rows
//! `system.ingress_groups.get` (`GET S/ingress-groups/{ingress_group_id}`) and `system.ingress_groups.frontend_config`
//! (`GET S/ingress-groups/{ingress_group_id}/frontend-config?frontend=<fe>`), cluster authority, ProductDispatch. As for
//! the `/limits` routes ([`crate::limits`]), CP-019 owns the read: CP-023 sends the inner `metadata.ingress_group.get`
//! through the agent's host method 0x0101 ([`MetadataForward`]), and storage reads the IngressGroup `0x0B` row under a
//! kernel grant minted for CP-023 only.
//!
//! - **Who.** The agent authorizes the route (`mgmt:system.ingress_groups.read`, storage's `internal.auz.evaluate` over
//!   `[System]`) before it dispatches. CP-023 pre-checks only: fields 3 and 4 must agree on a cluster authority
//!   (`ERR_MALFORMED_MESSAGE` otherwise) and the principal must be a system principal (`AUZ_DENIED` for a tenant's), all
//!   before anything is sent.
//! - **Target.** The chain is exactly `[System(cluster)]`, the cluster of field 3: CP-023 has no cluster identity of its
//!   own, so the accepting listener's authority is the one it holds the chain to (storage holds it to its own verified
//!   catalog). Any other chain is `ERR_MALFORMED_MESSAGE` (the agent builds it). The path parameters are exactly
//!   `ingress_group_id`; its text must parse as an `ig_` ID, and an unparseable one is `ERR_CONCEALED_NOT_FOUND`, the
//!   bytes an unknown group answers, with nothing sent.
//! - **Two revisions.** The body's own `revision` is the SEAM-11 `IngressRevision`, the semantic desired-state revision
//!   agents converge on: it is what the render's header and every JSON `revision` carry. The row's `record_revision` is
//!   the store's compare-and-set revision: it is only the ETag (SEAM-17 §3.3 revisions start at 1, as record revisions
//!   do: no offset, unlike `/limits`' generation + 1). The two move independently (lane ruling, nv-stx8 as SEAM-12
//!   co-owner). In JSON a revision is a decimal string (SEAM-02: generations in JSON are decimal strings).
//! - **`get`.** The group as JSON, field names mirroring SEAM-12 `IngressGroupNet` (IDs and addresses as their text
//!   forms, codes as lowercase names), plus `revision` and `etag`.
//! - **`frontend_config`.** The query is exactly `frontend=<token>` (SEAM-12 `Token`), re-validated here whatever the
//!   agent checked; anything else is `MGT_FIELD_INVALID`, with nothing sent. Only a `CustomerManaged` frontend is served
//!   (the SEAM-12 L1183 pull): a `Managed` one is `ERR_FEATURE_PLANNED` (501) with no text, since agent-managed reload
//!   (§3.10.4) is a later slice. The answer is `{frontend, revision, digest, text}`: `text` is
//!   `nv_stx_net::ingress::render_frontend` of the group at its `IngressRevision` (lint-clean by construction:
//!   INV-NET-07), `digest` its SHA-256 in lowercase hex. A group the model refuses (an unknown frontend, no endpoint, no
//!   serving member, ...) is `NET_FRONTEND_RENDER_INVALID` with no text (INV-NET-07).
//! - **Backend names** (INV-NET-27): `be_` and the first 8 bytes, in hex, of HMAC-SHA256 keyed by the group ID's 16
//!   bytes over the endpoint ID's 16 bytes: stable for a group and endpoint, opaque, and never an endpoint, tenant or
//!   namespace ID.
//! - **Stored body.** Decoded with nv-stx-metadata's body decoder (every §3.5 body rule), then converted to
//!   `IngressGroupNet` here. A body that does not decode or convert, or names another group, is `ERR_INTERNAL`: never a
//!   partial answer. CP-019's own refusals (the concealed not-found, `MD_QUORUM_UNAVAILABLE`, ...) pass through; a forward
//!   with no answer is `ERR_DEPENDENCY_UNAVAILABLE` (a read: retry).

use core::net::SocketAddr;

use nv_stx_errors::{ErrorCode, auz, err, mgt, net};
use nv_stx_metadata::records::ingress_group::{
    FrontendMode as StoredFrontendMode, IngressGroup, MemberDesired as StoredDesired,
    ProxyProtocol as StoredProxy, WeightMode as StoredWeights,
};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, PathParam, ScopeKind};
use nv_stx_net::endpoint::AliasName;
use nv_stx_net::haproxy::{BackendName, Token};
use nv_stx_net::ingress::{
    CheckPolicy, EndpointRoutes, FrontendMode, FrontendSpec, IngressGroupNet, MemberDesired,
    MemberNet, ProxyProtocol, RouteAlias, WeightMode,
};
use nv_stx_types::generation::IngressRevision;
use nv_stx_types::id::{EndpointId, IngressGroupId, NodeId};
use nv_stx_types::principal::{AuthorityScope, PrincipalHome};

use crate::security_profile::{Forwarded, MetadataForward};

/// `GET S/ingress-groups/{ingress_group_id}`.
pub const OP_GET: &str = "system.ingress_groups.get";
/// `GET S/ingress-groups/{ingress_group_id}/frontend-config?frontend=<fe>`.
pub const OP_FRONTEND_CONFIG: &str = "system.ingress_groups.frontend_config";

/// The inner operation CP-019 serves for both routes (storage's allowlist row for CP-023).
const INNER_GET: &str = "metadata.ingress_group.get";
/// The routes' one path parameter.
pub const PARAM_INGRESS_GROUP_ID: &str = "ingress_group_id";
/// `frontend_config`'s one query parameter.
pub const QUERY_FRONTEND: &str = "frontend";

/// The readiness check's settings for slice 1: SEAM-12 §3.10.2's illustrative values (pool `p-default`, `inter 2s`,
/// `fall 3`, `rise 2`; OD-NET-02 open), until the group or the node configuration carries them.
fn check_policy() -> Option<CheckPolicy> {
    Some(CheckPolicy {
        pool: Token::new("p-default")?,
        inter_s: 2,
        fall: 3,
        rise: 2,
    })
}

/// Whether `operation` is one of this module's routes.
#[must_use]
pub fn serves(operation: &str) -> bool {
    matches!(operation, OP_GET | OP_FRONTEND_CONFIG)
}

/// A problem document for `code`, or a bare 500 if the registry cannot render one (logged; never a success).
fn refuse(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id).unwrap_or_else(|| {
        tracing::error!(code = %code, "cp-023: an ingress-group refusal rendered no problem document");
        DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        }
    })
}

/// The group the request names (module docs: who, then target, then the parameter).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`, `AUZ_DENIED` or `ERR_CONCEALED_NOT_FOUND`.
fn target(request: &DispatchRequest) -> Result<IngressGroupId, ErrorCode> {
    let authority = request
        .authority
        .as_ref()
        .and_then(dispatch::AuthorityScope::to_domain)
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let principal = request
        .principal
        .as_ref()
        .and_then(dispatch::PrincipalContext::to_domain)
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let AuthorityScope::Cluster(cluster) = authority else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    if principal.authority != authority {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    // SEAM-14 INV-AUZ-62: a pre-check only (the decision is the agent's evaluate); a tenant's principal never reads the
    // cluster's infrastructure
    if !matches!(principal.home, PrincipalHome::System) {
        tracing::info!("cp-023: an ingress-group read by a tenant principal; refused");
        return Err(auz::AUZ_DENIED);
    }
    // SEAM-03 INV-MD-02: exactly the system scope of the cluster whose listener accepted the route
    let [system] = request.target_chain.as_slice() else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    if system.kind != ScopeKind::System as i32 || system.id.as_slice() != cluster.as_bytes() {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let [param] = request.path_params.as_slice() else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    if param.name != PARAM_INGRESS_GROUP_ID {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    // an unparseable or non-canonical ID answers exactly as an unknown group does: the typed ID must round-trip to the
    // very text sent (nv-stx3's SEAM-17 ruling of 16 November 2026)
    IngressGroupId::parse_text(&param.value)
        .ok()
        .filter(|g| g.to_text() == param.value)
        .ok_or(err::ERR_CONCEALED_NOT_FOUND)
}

/// `frontend_config`'s frontend: the query exactly `frontend=<token>`.
fn frontend_of(query: &[PathParam]) -> Option<Token> {
    let [q] = query else { return None };
    (q.name == QUERY_FRONTEND).then(|| Token::new(&q.value))?
}

/// The inner request: the dispatch's own request ID, chain, principal (field 4), idempotency binding (9, absent on a
/// read), deadline and principal state generation (14) as the agent sent them, the group's parameter in its canonical
/// text, no field 3, no query and no body.
fn inner(request: &DispatchRequest, group: IngressGroupId) -> DispatchRequest {
    DispatchRequest {
        request_id: request.request_id.clone(),
        operation: INNER_GET.to_owned(),
        target_chain: request.target_chain.clone(),
        path_params: vec![PathParam {
            name: PARAM_INGRESS_GROUP_ID.to_owned(),
            value: group.to_text(),
        }],
        principal: request.principal.clone(),
        idempotency: request.idempotency.clone(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    }
}

fn id16(b: &[u8]) -> Option<[u8; 16]> {
    <[u8; 16]>::try_from(b).ok()
}

/// The stored body as SEAM-12's `IngressGroupNet`, or `None` when any field does not convert (never a partial group).
fn to_net(g: &IngressGroup) -> Option<IngressGroupNet> {
    let endpoints = g
        .endpoints
        .iter()
        .map(|e| {
            Some(EndpointRoutes {
                endpoint_id: EndpointId::from_bytes(id16(&e.endpoint_id)?).ok()?,
                aliases: e
                    .aliases
                    .iter()
                    .map(|a| {
                        Some(RouteAlias {
                            name: AliasName::new(&a.name).ok()?,
                            virtual_hosted: a.virtual_hosted,
                        })
                    })
                    .collect::<Option<_>>()?,
            })
        })
        .collect::<Option<_>>()?;
    let members = g
        .members
        .iter()
        .map(|m| {
            Some(MemberNet {
                name: Token::new(&m.name)?,
                node_id: NodeId::from_bytes(id16(&m.node_id)?).ok()?,
                s3: m.s3.parse::<SocketAddr>().ok()?,
                s3_proxied: if m.s3_proxied.is_empty() {
                    None
                } else {
                    Some(m.s3_proxied.parse::<SocketAddr>().ok()?)
                },
                readiness_port: u16::try_from(m.readiness_port).ok()?,
                weight: u16::try_from(m.weight).ok()?,
                desired: match StoredDesired::from_code(m.desired)? {
                    StoredDesired::Serve => MemberDesired::Serve,
                    StoredDesired::Drain => MemberDesired::Drain,
                    StoredDesired::Remove => MemberDesired::Remove,
                },
            })
        })
        .collect::<Option<_>>()?;
    let frontends = g
        .frontends
        .iter()
        .map(|f| {
            Some(FrontendSpec {
                frontend_id: Token::new(&f.frontend_id)?,
                mode: match StoredFrontendMode::from_code(f.mode)? {
                    StoredFrontendMode::Managed => FrontendMode::Managed,
                    StoredFrontendMode::CustomerManaged => FrontendMode::CustomerManaged,
                },
                vips: f
                    .vips
                    .iter()
                    .map(|v| v.parse::<SocketAddr>().ok())
                    .collect::<Option<_>>()?,
            })
        })
        .collect::<Option<_>>()?;
    Some(IngressGroupNet {
        schema_version: u16::try_from(g.schema_version).ok()?,
        group_id: IngressGroupId::from_bytes(id16(&g.group_id)?).ok()?,
        endpoints,
        members,
        weights: match StoredWeights::from_code(g.weights)? {
            StoredWeights::Equal => WeightMode::Equal,
            StoredWeights::Capacity => WeightMode::Capacity,
        },
        slow_start_s: u16::try_from(g.slow_start_s).ok()?,
        proxy_protocol: match StoredProxy::from_code(g.proxy_protocol)? {
            StoredProxy::Off => ProxyProtocol::Off,
            StoredProxy::V2 => ProxyProtocol::V2,
        },
        frontends,
        drain_bound_s: g.drain_bound_s,
    })
}

/// Lowercase hex of `b`.
fn hex(b: &[u8]) -> String {
    use core::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

/// The opaque backend name of `endpoint` in `group` (module docs; INV-NET-27).
#[must_use]
pub fn backend_name(group: &IngressGroupId, endpoint: &EndpointId) -> Option<BackendName> {
    use aws_lc_rs::hmac;
    let key = hmac::Key::new(hmac::HMAC_SHA256, group.as_bytes());
    let tag = hmac::sign(&key, endpoint.as_bytes());
    BackendName::new(&format!("be_{}", hex(tag.as_ref().get(..8)?)))
}

/// The group CP-019 answered, checked and converted.
struct Read {
    group: IngressGroupNet,
    /// The body's own SEAM-11 revision (module docs, two revisions).
    ingress_revision: IngressRevision,
    /// The row's compare-and-set revision: the ETag only.
    record_revision: u64,
}

/// The group CP-019 answered, checked and converted, with both revisions.
///
/// # Errors
/// CP-019's own problem, passed through; `ERR_DEPENDENCY_UNAVAILABLE` for a forward with no answer; `ERR_INTERNAL` for
/// a 200 without a record revision or with a body that does not decode, convert or name this group.
fn read(
    request: &DispatchRequest,
    group: IngressGroupId,
    id: &[u8; 16],
    forward: &dyn MetadataForward,
) -> Result<Read, DispatchResponse> {
    let r = match forward.forward(&inner(request, group)) {
        Forwarded::Answered(r) if r.status == 200 => r,
        Forwarded::Answered(r) => return Err(r),
        // a read wrote nothing whatever became of it: retry
        Forwarded::NotSent | Forwarded::Unknown => {
            return Err(refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id));
        }
    };
    let Some(revision) = r.etag_revision.filter(|v| *v > 0) else {
        tracing::error!("cp-023: CP-019's ingress group answer has no record revision");
        return Err(refuse(err::ERR_INTERNAL, id));
    };
    let stored: IngressGroup = match nv_stx_metadata::records::publication::decode_body(&r.body) {
        Ok(g) => g,
        Err(_) => {
            tracing::error!("cp-023: CP-019's ingress group body does not decode");
            return Err(refuse(err::ERR_INTERNAL, id));
        }
    };
    // the body decoder refuses a zero revision; refused here too rather than trusted
    let Some(ingress_revision) = IngressRevision::new(stored.revision) else {
        tracing::error!("cp-023: a stored ingress group has no IngressRevision");
        return Err(refuse(err::ERR_INTERNAL, id));
    };
    match to_net(&stored) {
        Some(g) if g.group_id == group => Ok(Read {
            group: g,
            ingress_revision,
            record_revision: revision,
        }),
        Some(_) => {
            tracing::error!("cp-023: CP-019 answered another ingress group");
            Err(refuse(err::ERR_INTERNAL, id))
        }
        None => {
            tracing::error!("cp-023: a stored ingress group does not convert to IngressGroupNet");
            Err(refuse(err::ERR_INTERNAL, id))
        }
    }
}

fn desired_name(d: MemberDesired) -> &'static str {
    match d {
        MemberDesired::Serve => "serve",
        MemberDesired::Drain => "drain",
        MemberDesired::Remove => "remove",
    }
}

/// The group's JSON (module docs, `get`): `revision` the body's, `etag` the record's.
fn group_json(r: &Read) -> serde_json::Value {
    let g = &r.group;
    use serde_json::json;
    json!({
        "schema_version": g.schema_version,
        "group_id": g.group_id.to_text(),
        "endpoints": g.endpoints.iter().map(|e| json!({
            "endpoint_id": e.endpoint_id.to_text(),
            "aliases": e.aliases.iter().map(|a| json!({
                "name": a.name.as_str(),
                "virtual_hosted": a.virtual_hosted,
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "members": g.members.iter().map(|m| json!({
            "name": m.name.as_str(),
            "node_id": m.node_id.to_text(),
            "s3": m.s3.to_string(),
            "s3_proxied": m.s3_proxied.map(|a| a.to_string()),
            "readiness_port": m.readiness_port,
            "weight": m.weight,
            "desired": desired_name(m.desired),
        })).collect::<Vec<_>>(),
        "weights": match g.weights {
            WeightMode::Equal => "equal",
            WeightMode::Capacity => "capacity",
        },
        "slow_start_s": g.slow_start_s,
        "proxy_protocol": match g.proxy_protocol {
            ProxyProtocol::Off => "off",
            ProxyProtocol::V2 => "v2",
        },
        "frontends": g.frontends.iter().map(|f| json!({
            "frontend_id": f.frontend_id.as_str(),
            "mode": match f.mode {
                FrontendMode::Managed => "managed",
                FrontendMode::CustomerManaged => "customer_managed",
            },
            "vips": f.vips.iter().map(ToString::to_string).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "drain_bound_s": g.drain_bound_s,
        // a generation in JSON is a decimal string (SEAM-02)
        "revision": r.ingress_revision.get().to_string(),
        "etag": format!("\"r{}\"", r.record_revision),
    })
}

fn get(
    request: &DispatchRequest,
    id: &[u8; 16],
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    let group = match target(request) {
        Ok(g) => g,
        Err(code) => return refuse(code, id),
    };
    // the route takes no query parameter: any query is refused, never ignored
    if !request.query.is_empty() {
        return refuse(mgt::MGT_FIELD_INVALID, id);
    }
    match read(request, group, id, forward) {
        Ok(r) => DispatchResponse {
            status: 200,
            body: group_json(&r).to_string().into_bytes(),
            etag_revision: Some(r.record_revision),
            audit_ref: Vec::new(),
        },
        Err(r) => r,
    }
}

fn frontend_config(
    request: &DispatchRequest,
    id: &[u8; 16],
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    let group = match target(request) {
        Ok(g) => g,
        Err(code) => return refuse(code, id),
    };
    let Some(frontend) = frontend_of(&request.query) else {
        return refuse(mgt::MGT_FIELD_INVALID, id);
    };
    let Read {
        group: g,
        ingress_revision,
        ..
    } = match read(request, group, id, forward) {
        Ok(r) => r,
        Err(r) => return r,
    };
    // only a CustomerManaged frontend is pulled (SEAM-12 L1183); a Managed one is the agent's reload (§3.10.4), a later
    // slice, so it is planned, never rendered (an unknown frontend is the model's refusal below)
    if g.frontends
        .iter()
        .any(|f| f.frontend_id == frontend && f.mode == FrontendMode::Managed)
    {
        tracing::info!("cp-023: frontend-config for a managed frontend; planned, not served");
        return refuse(err::ERR_FEATURE_PLANNED, id);
    }
    let Some(check) = check_policy() else {
        return refuse(err::ERR_INTERNAL, id);
    };
    // SEAM-12 INV-NET-27: every endpoint's opaque name, derived before rendering (none may fail)
    let Some(names) = g
        .endpoints
        .iter()
        .map(|e| Some((e.endpoint_id, backend_name(&g.group_id, &e.endpoint_id)?)))
        .collect::<Option<Vec<_>>>()
    else {
        return refuse(err::ERR_INTERNAL, id);
    };
    let Some((_, fallback)) = names.first().cloned() else {
        // SEAM-12 INV-NET-07: a group with no endpoint renders nothing
        return refuse(net::NET_FRONTEND_RENDER_INVALID, id);
    };
    let name_of = |e: &EndpointId| {
        names
            .iter()
            .find(|(n, _)| n == e)
            .map_or_else(|| fallback.clone(), |(_, b)| b.clone())
    };
    // SEAM-12 INV-NET-07: a model or render refusal (lint included) delivers no text
    match nv_stx_net::ingress::render_frontend(&g, ingress_revision, &frontend, name_of, &check) {
        Ok(rendered) => {
            let digest =
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, rendered.text.as_bytes());
            let body = serde_json::json!({
                "frontend": frontend.as_str(),
                // a generation in JSON is a decimal string (SEAM-02)
                "revision": ingress_revision.get().to_string(),
                "digest": hex(digest.as_ref()),
                "text": rendered.text,
            });
            DispatchResponse {
                status: 200,
                body: body.to_string().into_bytes(),
                etag_revision: None,
                audit_ref: Vec::new(),
            }
        }
        Err(e) => {
            tracing::info!(reason = ?e, "cp-023: the ingress group does not render for this frontend");
            refuse(e.code(), id)
        }
    }
}

/// Handles one ingress-group route (module docs); `request.operation` is one [`serves`] names.
pub fn route(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        // decode_request refuses it first; never reached
        return DispatchResponse {
            status: 400,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
    };
    match request.operation.as_str() {
        OP_GET => get(request, &id, forward),
        OP_FRONTEND_CONFIG => frontend_config(request, &id, forward),
        _ => refuse(err::ERR_UNSUPPORTED, &id),
    }
}

#[cfg(test)]
mod tests;
