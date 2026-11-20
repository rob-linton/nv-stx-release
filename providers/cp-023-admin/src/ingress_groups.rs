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
//!   agent checked; anything else is `MGT_FIELD_INVALID`, with nothing sent. Both modes render (S5.8 slice 9 lifted the
//!   `Managed` refusal: the render model is mode-independent; a `Managed` frontend's host agent also takes it through
//!   the closed internal op, [`frontend_config_internal`]). The answer is `{frontend, revision, digest, text}`: `text` is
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
use nv_stx_net::haproxy::{BackendName, Token, WEIGHTS};
use nv_stx_net::ingress::{
    CheckPolicy, EndpointRoutes, FrontendMode, FrontendSpec, IngressGroupNet, MemberDesired,
    MemberNet, ModelError, ProxyProtocol, RouteAlias, WeightMode,
};
use nv_stx_types::generation::IngressRevision;
use nv_stx_types::id::{EndpointId, IngressGroupId, NodeId};
use nv_stx_types::principal::{AuthorityScope, PrincipalHome};

use crate::security_profile::{Forwarded, MetadataForward};

/// `GET S/ingress-groups/{ingress_group_id}`.
pub const OP_GET: &str = "system.ingress_groups.get";
/// `GET S/ingress-groups/{ingress_group_id}/frontend-config?frontend=<fe>`.
pub const OP_FRONTEND_CONFIG: &str = "system.ingress_groups.frontend_config";

/// (S5.8 slice 2) `PUT S/ingress-groups/{ingress_group_id}`.
pub const OP_UPDATE: &str = "system.ingress_groups.update";

/// The inner operation CP-019 serves for both routes (storage's allowlist row for CP-023).
const INNER_GET: &str = "metadata.ingress_group.get";
/// (S5.8 slice 2) The inner operation CP-019 serves for the write (storage's allowlist row for CP-023).
const INNER_PUT: &str = "metadata.ingress_group.put";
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
    matches!(operation, OP_GET | OP_FRONTEND_CONFIG | OP_UPDATE)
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
    decoded(&r, group, id)
}

/// CP-019's 200 for `group` (a read's, or a write's stored body) checked and converted, with both revisions.
///
/// # Errors
/// `ERR_INTERNAL` for a 200 without a record revision or with a body that does not decode, convert or name `group`.
fn decoded(
    r: &DispatchResponse,
    group: IngressGroupId,
    id: &[u8; 16],
) -> Result<Read, DispatchResponse> {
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

/// The group's JSON (module docs, `get`): [`net_json`], plus `revision` (the body's) and `etag` (the record's).
fn group_json(r: &Read) -> serde_json::Value {
    let mut v = net_json(&r.group);
    if let Some(m) = v.as_object_mut() {
        // a generation in JSON is a decimal string (SEAM-02)
        m.insert(
            "revision".to_owned(),
            r.ingress_revision.get().to_string().into(),
        );
        m.insert(
            "etag".to_owned(),
            format!("\"r{}\"", r.record_revision).into(),
        );
    }
    v
}

/// The group's own fields as JSON, as `get` emits them (module docs, `get`) and a PUT body carries them:
/// [`parse_put_body`] is its inverse.
fn net_json(g: &IngressGroupNet) -> serde_json::Value {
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
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// S5.8 slice 2 part E (parse half): the PUT body of `PUT S/ingress-groups/{ig}` ([`put`]).
//
// The body is the JSON `get` emits ([`net_json`]) without the server-owned `revision` and `etag` (a PUT names the
// revision it replaces in If-Match, never in the body). Decoding is strict, and every refusal names the JSON field path
// (`members[0].s3`), never a value:
// - the body is at most [`MAX_PUT_BODY_BYTES`] and is one JSON object;
// - an unknown or a duplicate key, a missing required field, a wrong JSON type or a value its type refuses is
//   `MGT_FIELD_INVALID`;
// - required: `schema_version` (1), `endpoints`, `members`, `frontends` and every field of their elements, except a
//   member's `s3_proxied` (absent or `null`: none); optional with SEAM-12 §3.9's defaults: `weights` (`equal`),
//   `slow_start_s` (60), `proxy_protocol` (`off`), `drain_bound_s` (120); `group_id` may be absent, and when present it
//   is the path's group;
// - every typed field parses through its own type (`Token`, `AliasName`, the canonical `ig_`/`ep_`/`nd_` text, a
//   canonical `SocketAddr`, the lowercase enum names); lists keep IngressGroupNet's bounds (`MAX_*`); member names,
//   frontend IDs and endpoint IDs are unique (the store refuses repeats); a capacity weight is in `WEIGHTS`;
// - the parsed group must render: every frontend goes through `render_frontend` (model, render and lint) with the
//   routes' own `CheckPolicy` and backend names, so a group that cannot render is `NET_FRONTEND_RENDER_INVALID` before
//   anything is stored (INV-NET-07). A group with no frontend renders nothing and is refused the same way.
// ---------------------------------------------------------------------------------------------------------------------

/// The largest PUT body accepted: min(16,384 bytes, the store's ceiling), so the route never takes a body the store
/// would refuse. 16,384 is nv-stx3's SEAM-17 ruling (16 November 2026); the SEAM-17 owner may change it. The store's
/// ceiling is `nv_stx_metadata::value::MAX_VALUE_LEN` (64 KiB, SEAM-03 `value.rs`): the 0x0340 record has no tighter
/// body cap of its own, and its protobuf body is never much larger than the JSON it came from (IDs shrink from 29
/// characters to 16 bytes, keys become one-byte tags; only the four defaulted fields can add a few bytes).
pub(crate) const MAX_PUT_BODY_BYTES: usize = {
    const RULED: usize = 16 * 1024;
    if RULED < nv_stx_metadata::value::MAX_VALUE_LEN {
        RULED
    } else {
        nv_stx_metadata::value::MAX_VALUE_LEN
    }
};

/// What is wrong with one field of a PUT body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FieldProblem {
    /// A key the shape does not have.
    Unknown,
    /// A key given twice in one object, or a member name, frontend ID or endpoint ID given twice in its list.
    Duplicate,
    /// A required field is absent.
    Missing,
    /// The wrong JSON type (a string for a number, a float for an integer, ...).
    WrongType,
    /// The right JSON type, refused by the field's own type (a bad alias, a non-canonical ID or address, an unknown
    /// enum name, a wildcard address, schema version not 1).
    Invalid,
    /// A number or a list length outside its bounds.
    OutOfRange,
    /// `group_id` names another group than the path.
    Mismatch,
}

/// Why a PUT body is refused; [`PutBodyError::code`] is the registered code. Nothing is stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PutBodyError {
    /// Over [`MAX_PUT_BODY_BYTES`].
    TooLarge,
    /// Not one JSON object (syntax, trailing bytes, nesting too deep, another top-level type).
    NotJson,
    /// One field: `path` names it (`members[0].s3`), never its value.
    Field {
        /// The JSON field path.
        path: String,
        /// What is wrong with it.
        problem: FieldProblem,
    },
    /// The group has no frontend: it renders nothing.
    NoFrontend,
    /// `frontend` does not render: the SEAM-12 model's (or renderer's) refusal.
    Unrenderable {
        /// The frontend refused.
        frontend: Token,
        /// Why.
        reason: ModelError,
    },
    /// The routes' own settings or backend names could not be built (never expected).
    Internal,
}

impl PutBodyError {
    /// The registered code: a shape or type problem is `MGT_FIELD_INVALID`, an unrenderable group
    /// `NET_FRONTEND_RENDER_INVALID`.
    pub(crate) fn code(&self) -> ErrorCode {
        match self {
            Self::TooLarge | Self::NotJson | Self::Field { .. } => mgt::MGT_FIELD_INVALID,
            Self::NoFrontend | Self::Unrenderable { .. } => net::NET_FRONTEND_RENDER_INVALID,
            Self::Internal => err::ERR_INTERNAL,
        }
    }

    /// The JSON field path a field refusal names.
    pub(crate) fn field(&self) -> Option<&str> {
        match self {
            Self::Field { path, .. } => Some(path),
            _ => None,
        }
    }
}

/// A JSON value that keeps every member of an object in order, duplicates included (serde_json's `Value` keeps the
/// last one silently), so the walk below can refuse a duplicate key by its path.
enum Json {
    Null,
    Bool(bool),
    Num(serde_json::Number),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl<'de> serde::Deserialize<'de> for Json {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(JsonVisitor)
    }
}

struct JsonVisitor;

impl<'de> serde::de::Visitor<'de> for JsonVisitor {
    type Value = Json;

    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_unit<E>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }
    fn visit_none<E>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }
    fn visit_bool<E>(self, v: bool) -> Result<Json, E> {
        Ok(Json::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Json, E> {
        Ok(Json::Num(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Json, E> {
        Ok(Json::Num(v.into()))
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Json, E> {
        serde_json::Number::from_f64(v)
            .map(Json::Num)
            .ok_or_else(|| E::custom("a non-finite number"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Json, E> {
        Ok(Json::Str(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Json, E> {
        Ok(Json::Str(v))
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Json, A::Error> {
        let mut v = Vec::new();
        while let Some(x) = a.next_element()? {
            v.push(x);
        }
        Ok(Json::Arr(v))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<Json, A::Error> {
        let mut v = Vec::new();
        while let Some(entry) = a.next_entry::<String, Json>()? {
            v.push(entry);
        }
        Ok(Json::Obj(v))
    }
}

fn field_err(path: String, problem: FieldProblem) -> PutBodyError {
    PutBodyError::Field { path, problem }
}

/// `{path}[{i}]`.
fn index(path: &str, i: usize) -> String {
    format!("{path}[{i}]")
}

/// One JSON object of a known shape: unknown and duplicate keys already refused.
struct Fields<'a> {
    path: String,
    entries: &'a [(String, Json)],
}

impl<'a> Fields<'a> {
    /// The object at `path`, whose keys must be among `known`, each at most once.
    fn of(v: &'a Json, path: String, known: &[&str]) -> Result<Self, PutBodyError> {
        let Json::Obj(entries) = v else {
            return Err(field_err(path, FieldProblem::WrongType));
        };
        let at = |k: &str| {
            // a key is caller text: only a field-shaped one is named, never arbitrary bytes
            let shaped = (1..=32).contains(&k.len())
                && k.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
            let k = if shaped { k } else { "<key>" };
            if path.is_empty() {
                k.to_owned()
            } else {
                format!("{path}.{k}")
            }
        };
        for (i, (k, _)) in entries.iter().enumerate() {
            if !known.contains(&k.as_str()) {
                return Err(field_err(at(k), FieldProblem::Unknown));
            }
            if entries.iter().take(i).any(|(p, _)| p == k) {
                return Err(field_err(at(k), FieldProblem::Duplicate));
            }
        }
        Ok(Self { path, entries })
    }

    /// The path of field `name` of this object.
    fn at(&self, name: &str) -> String {
        if self.path.is_empty() {
            name.to_owned()
        } else {
            format!("{}.{name}", self.path)
        }
    }

    fn opt(&self, name: &str) -> Option<&'a Json> {
        self.entries.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    fn req(&self, name: &str) -> Result<&'a Json, PutBodyError> {
        self.opt(name)
            .ok_or_else(|| field_err(self.at(name), FieldProblem::Missing))
    }
}

fn string<'a>(v: &'a Json, path: &str) -> Result<&'a str, PutBodyError> {
    match v {
        Json::Str(s) => Ok(s),
        _ => Err(field_err(path.to_owned(), FieldProblem::WrongType)),
    }
}

fn boolean(v: &Json, path: &str) -> Result<bool, PutBodyError> {
    match v {
        Json::Bool(b) => Ok(*b),
        _ => Err(field_err(path.to_owned(), FieldProblem::WrongType)),
    }
}

/// A non-negative integer in `range` (a float or a negative number is the wrong type).
fn uint(v: &Json, path: &str, range: core::ops::RangeInclusive<u64>) -> Result<u64, PutBodyError> {
    let Json::Num(n) = v else {
        return Err(field_err(path.to_owned(), FieldProblem::WrongType));
    };
    let n = n
        .as_u64()
        .ok_or_else(|| field_err(path.to_owned(), FieldProblem::WrongType))?;
    if range.contains(&n) {
        Ok(n)
    } else {
        Err(field_err(path.to_owned(), FieldProblem::OutOfRange))
    }
}

fn u16_in(
    v: &Json,
    path: &str,
    range: core::ops::RangeInclusive<u16>,
) -> Result<u16, PutBodyError> {
    let n = uint(v, path, u64::from(*range.start())..=u64::from(*range.end()))?;
    u16::try_from(n).map_err(|_| field_err(path.to_owned(), FieldProblem::OutOfRange))
}

/// An array of `lengths` elements.
fn array<'a>(
    v: &'a Json,
    path: &str,
    lengths: core::ops::RangeInclusive<usize>,
) -> Result<&'a [Json], PutBodyError> {
    let Json::Arr(a) = v else {
        return Err(field_err(path.to_owned(), FieldProblem::WrongType));
    };
    if lengths.contains(&a.len()) {
        Ok(a)
    } else {
        Err(field_err(path.to_owned(), FieldProblem::OutOfRange))
    }
}

/// A string `parse` accepts.
fn typed<T>(
    v: &Json,
    path: &str,
    parse: impl FnOnce(&str) -> Option<T>,
) -> Result<T, PutBodyError> {
    parse(string(v, path)?).ok_or_else(|| field_err(path.to_owned(), FieldProblem::Invalid))
}

/// A typed ID in its canonical text only (the text must round-trip, as `target` requires of the path).
fn id_text<K: nv_stx_types::id::IdKind>(
    v: &Json,
    path: &str,
) -> Result<nv_stx_types::id::TypedId<K>, PutBodyError> {
    typed(v, path, |s| {
        nv_stx_types::id::TypedId::<K>::parse_text(s)
            .ok()
            .filter(|id| id.to_text() == s)
    })
}

/// A canonical `SocketAddr` text (the store's own rule: it renders back to itself), never a wildcard address or port 0.
fn address(v: &Json, path: &str) -> Result<SocketAddr, PutBodyError> {
    typed(v, path, |s| {
        s.parse::<SocketAddr>().ok().filter(|a| {
            // SEAM-12 INV-NET-01: no wildcard or unspecified address anywhere, HAProxy configs included
            a.to_string() == s && !a.ip().is_unspecified() && a.port() != 0
        })
    })
}

fn endpoint_of(v: &Json, path: String) -> Result<EndpointRoutes, PutBodyError> {
    let f = Fields::of(v, path, &["endpoint_id", "aliases"])?;
    let endpoint_id = id_text(f.req("endpoint_id")?, &f.at("endpoint_id"))?;
    let aliases_path = f.at("aliases");
    let aliases = array(
        f.req("aliases")?,
        &aliases_path,
        1..=nv_stx_net::ingress::MAX_ALIASES,
    )?
    .iter()
    .enumerate()
    .map(|(i, a)| {
        let a = Fields::of(a, index(&aliases_path, i), &["name", "virtual_hosted"])?;
        Ok(RouteAlias {
            name: typed(a.req("name")?, &a.at("name"), |s| AliasName::new(s).ok())?,
            virtual_hosted: boolean(a.req("virtual_hosted")?, &a.at("virtual_hosted"))?,
        })
    })
    .collect::<Result<_, PutBodyError>>()?;
    Ok(EndpointRoutes {
        endpoint_id,
        aliases,
    })
}

fn member_of(v: &Json, path: String) -> Result<MemberNet, PutBodyError> {
    let f = Fields::of(
        v,
        path,
        &[
            "name",
            "node_id",
            "s3",
            "s3_proxied",
            "readiness_port",
            "weight",
            "desired",
        ],
    )?;
    Ok(MemberNet {
        name: typed(f.req("name")?, &f.at("name"), Token::new)?,
        node_id: id_text(f.req("node_id")?, &f.at("node_id"))?,
        s3: address(f.req("s3")?, &f.at("s3"))?,
        s3_proxied: match f.opt("s3_proxied") {
            None | Some(Json::Null) => None,
            Some(a) => Some(address(a, &f.at("s3_proxied"))?),
        },
        readiness_port: u16_in(
            f.req("readiness_port")?,
            &f.at("readiness_port"),
            1..=u16::MAX,
        )?,
        // A capacity weight is in [25, 256], SEAM-12 §3.9 (the max/min ratio is the model's check below)
        weight: u16_in(f.req("weight")?, &f.at("weight"), WEIGHTS)?,
        desired: typed(f.req("desired")?, &f.at("desired"), |s| match s {
            "serve" => Some(MemberDesired::Serve),
            "drain" => Some(MemberDesired::Drain),
            "remove" => Some(MemberDesired::Remove),
            _ => None,
        })?,
    })
}

fn frontend_spec_of(v: &Json, path: String) -> Result<FrontendSpec, PutBodyError> {
    let f = Fields::of(v, path, &["frontend_id", "mode", "vips"])?;
    let vips_path = f.at("vips");
    Ok(FrontendSpec {
        frontend_id: typed(f.req("frontend_id")?, &f.at("frontend_id"), Token::new)?,
        mode: typed(f.req("mode")?, &f.at("mode"), |s| match s {
            "managed" => Some(FrontendMode::Managed),
            "customer_managed" => Some(FrontendMode::CustomerManaged),
            _ => None,
        })?,
        vips: array(
            f.req("vips")?,
            &vips_path,
            0..=nv_stx_net::ingress::MAX_VIPS,
        )?
        .iter()
        .enumerate()
        .map(|(i, a)| address(a, &index(&vips_path, i)))
        .collect::<Result<_, _>>()?,
    })
}

/// The elements of list `name` of `f`, at most `max`, each through `each`; `key` names each element's unique field.
fn list<T, K: PartialEq>(
    f: &Fields<'_>,
    name: &str,
    max: usize,
    each: impl Fn(&Json, String) -> Result<T, PutBodyError>,
    key: impl Fn(&T) -> (K, &'static str),
) -> Result<Vec<T>, PutBodyError> {
    let path = f.at(name);
    let mut out: Vec<T> = Vec::new();
    for (i, v) in array(f.req(name)?, &path, 0..=max)?.iter().enumerate() {
        let item = each(v, index(&path, i))?;
        let (k, field) = key(&item);
        if out.iter().any(|o| key(o).0 == k) {
            return Err(field_err(
                format!("{}.{field}", index(&path, i)),
                FieldProblem::Duplicate,
            ));
        }
        out.push(item);
    }
    Ok(out)
}

/// The body's group (module section above), before the render check.
fn group_of(root: &Json, path_ig: &IngressGroupId) -> Result<IngressGroupNet, PutBodyError> {
    use nv_stx_net::ingress as ig;
    let f = Fields::of(
        root,
        String::new(),
        &[
            "schema_version",
            "group_id",
            "endpoints",
            "members",
            "weights",
            "slow_start_s",
            "proxy_protocol",
            "frontends",
            "drain_bound_s",
        ],
    )?;
    let schema_version = u16_in(f.req("schema_version")?, "schema_version", 0..=u16::MAX)?;
    if schema_version != ig::SCHEMA_VERSION {
        return Err(field_err(
            "schema_version".to_owned(),
            FieldProblem::Invalid,
        ));
    }
    if let Some(v) = f.opt("group_id") {
        let named: IngressGroupId = id_text(v, "group_id")?;
        if named != *path_ig {
            return Err(field_err("group_id".to_owned(), FieldProblem::Mismatch));
        }
    }
    let endpoints = list(&f, "endpoints", ig::MAX_ENDPOINTS, endpoint_of, |e| {
        (e.endpoint_id, "endpoint_id")
    })?;
    let members = list(&f, "members", ig::MAX_MEMBERS, member_of, |m| {
        (m.name.clone(), "name")
    })?;
    let frontends = list(&f, "frontends", ig::MAX_FRONTENDS, frontend_spec_of, |s| {
        (s.frontend_id.clone(), "frontend_id")
    })?;
    Ok(IngressGroupNet {
        schema_version,
        group_id: *path_ig,
        endpoints,
        members,
        weights: match f.opt("weights") {
            None => WeightMode::Equal,
            Some(v) => typed(v, "weights", |s| match s {
                "equal" => Some(WeightMode::Equal),
                "capacity" => Some(WeightMode::Capacity),
                _ => None,
            })?,
        },
        slow_start_s: match f.opt("slow_start_s") {
            None => ig::DEFAULT_SLOW_START_S,
            Some(v) => u16_in(v, "slow_start_s", 0..=u16::MAX)?,
        },
        proxy_protocol: match f.opt("proxy_protocol") {
            None => ProxyProtocol::Off,
            Some(v) => typed(v, "proxy_protocol", |s| match s {
                "off" => Some(ProxyProtocol::Off),
                "v2" => Some(ProxyProtocol::V2),
                _ => None,
            })?,
        },
        frontends,
        drain_bound_s: match f.opt("drain_bound_s") {
            None => ig::DEFAULT_DRAIN_BOUND_S,
            Some(v) => {
                let n = uint(v, "drain_bound_s", 0..=u64::from(ig::MAX_DRAIN_BOUND_S))?;
                u32::try_from(n)
                    .map_err(|_| field_err("drain_bound_s".to_owned(), FieldProblem::OutOfRange))?
            }
        },
    })
}

/// SEAM-12 INV-NET-07 at PUT time: every frontend of `g` renders (model, render, lint) with the routes' own check
/// policy and backend names, or the group is refused before anything is stored.
fn renderable(g: &IngressGroupNet) -> Result<(), PutBodyError> {
    let Some(first) = g.frontends.first() else {
        return Err(PutBodyError::NoFrontend);
    };
    let check = check_policy().ok_or(PutBodyError::Internal)?;
    // SEAM-12 INV-NET-27: the same opaque names `frontend_config` renders with
    let names = g
        .endpoints
        .iter()
        .map(|e| Some((e.endpoint_id, backend_name(&g.group_id, &e.endpoint_id)?)))
        .collect::<Option<Vec<_>>>()
        .ok_or(PutBodyError::Internal)?;
    let Some((_, fallback)) = names.first().cloned() else {
        return Err(PutBodyError::Unrenderable {
            frontend: first.frontend_id.clone(),
            reason: ModelError::NoEndpoints,
        });
    };
    let name_of = |e: &EndpointId| {
        names
            .iter()
            .find(|(n, _)| n == e)
            .map_or_else(|| fallback.clone(), |(_, b)| b.clone())
    };
    // the revision only labels the text: any valid one judges renderability alike
    let revision = IngressRevision::new(1).ok_or(PutBodyError::Internal)?;
    for fe in &g.frontends {
        nv_stx_net::ingress::render_frontend(g, revision, &fe.frontend_id, name_of, &check)
            .map_err(|reason| PutBodyError::Unrenderable {
                frontend: fe.frontend_id.clone(),
                reason,
            })?;
    }
    Ok(())
}

/// Parses and validates a `PUT S/ingress-groups/{ig}` body for the path's group `path_ig` (module section above): the
/// group to store, or why nothing is stored.
///
/// # Errors
/// A [`PutBodyError`]: `MGT_FIELD_INVALID` naming the field path, or `NET_FRONTEND_RENDER_INVALID`.
pub(crate) fn parse_put_body(
    path_ig: &IngressGroupId,
    body: &[u8],
) -> Result<IngressGroupNet, PutBodyError> {
    if body.len() > MAX_PUT_BODY_BYTES {
        return Err(PutBodyError::TooLarge);
    }
    let root: Json = serde_json::from_slice(body).map_err(|_| PutBodyError::NotJson)?;
    if !matches!(root, Json::Obj(_)) {
        return Err(PutBodyError::NotJson);
    }
    let g = group_of(&root, path_ig)?;
    renderable(&g)?;
    Ok(g)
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
    // (S5.8 slice 9) both modes render the same text: the render model is mode-independent; a Managed frontend is also
    // delivered by its host's agent reconciler (§3.10.4) through the closed internal op ([`frontend_config_internal`])
    match rendered(&g, ingress_revision, &frontend, id) {
        Ok((text, digest)) => {
            let body = serde_json::json!({
                "frontend": frontend.as_str(),
                // a generation in JSON is a decimal string (SEAM-02)
                "revision": ingress_revision.get().to_string(),
                "digest": digest,
                "text": text,
            });
            DispatchResponse {
                status: 200,
                body: body.to_string().into_bytes(),
                etag_revision: None,
                audit_ref: Vec::new(),
            }
        }
        Err(r) => r,
    }
}

/// `frontend` of `g` at `ingress_revision`, rendered: the text and its SHA-256 in lowercase hex.
///
/// # Errors
/// The refusal to answer: `ERR_INTERNAL` (no check settings or backend name), `NET_FRONTEND_RENDER_INVALID` (no
/// endpoint) or the model's own code (INV-NET-07: no text is ever delivered on a refusal).
fn rendered(
    g: &IngressGroupNet,
    ingress_revision: IngressRevision,
    frontend: &Token,
    id: &[u8; 16],
) -> Result<(String, String), DispatchResponse> {
    let Some(check) = check_policy() else {
        return Err(refuse(err::ERR_INTERNAL, id));
    };
    // SEAM-12 INV-NET-27: every endpoint's opaque name, derived before rendering (none may fail)
    let Some(names) = g
        .endpoints
        .iter()
        .map(|e| Some((e.endpoint_id, backend_name(&g.group_id, &e.endpoint_id)?)))
        .collect::<Option<Vec<_>>>()
    else {
        return Err(refuse(err::ERR_INTERNAL, id));
    };
    let Some((_, fallback)) = names.first().cloned() else {
        // SEAM-12 INV-NET-07: a group with no endpoint renders nothing
        return Err(refuse(net::NET_FRONTEND_RENDER_INVALID, id));
    };
    let name_of = |e: &EndpointId| {
        names
            .iter()
            .find(|(n, _)| n == e)
            .map_or_else(|| fallback.clone(), |(_, b)| b.clone())
    };
    // SEAM-12 INV-NET-07: a model or render refusal (lint included) delivers no text
    match nv_stx_net::ingress::render_frontend(g, ingress_revision, frontend, name_of, &check) {
        Ok(rendered) => {
            let digest =
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, rendered.text.as_bytes());
            Ok((rendered.text, hex(digest.as_ref())))
        }
        Err(e) => {
            tracing::info!(reason = ?e, "cp-023: the ingress group does not render for this frontend");
            Err(refuse(e.code(), id))
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// S5.8 slice 9: the closed internal frontend-config op (SEAM-14 owner ruling, nv-stx7, 20 Nov 2026 (S5.8 slice 9,
// option b); the XO's four conditions; the `OutboxScanGrant` precedent of SEAM-14 §3.16.1).
//
// - **Who.** Only the agent: the op rides `nv_stx_mgmt_api::dispatch::METHOD_FRONTEND_CONFIG_INTERNAL` on CP-023's
//   `nvpv/1` session, whose peer `nv_stx_provider_sdk::nvpv::serve_session` authenticated before `HELLO` as the agent's
//   account (`SO_PEERCRED` uid = `NVSTX_PROVIDER_HOST_UID`, initial pid namespace only, INV-EXT-85). No field names the
//   caller. It builds no RequestContext or PrincipalContext and asks no evaluator: a request carrying a principal (the
//   routed path's shape) is refused, and the op is refused on `METHOD_ROUTE` ([`crate::provider::route_bound`]).
// - **Scope from authority.** The binding is this node's `[frontend]` (interim (D3), replaced by the assignment record
//   (SEAM-11/12)): root-owned node.toml, written by the helper into this process's drop-in, read once at start
//   ([`FrontendBinding`]). The op takes no group or frontend: a request that names any scope (chain, path parameter,
//   query, body) is the concealed not-found, and so are no binding and a binding whose frontend the live record no
//   longer lists (a stale node.toml never renders a removed frontend).
// - **Read-only.** One `metadata.ingress_group.get` through the agent (no key, no If-Match, no write path); the answer
//   is exactly `{text, digest, revision}`. The text names certificate paths only: a rendering that held PEM material
//   is refused, never stripped.
// ---------------------------------------------------------------------------------------------------------------------

/// This node's frontend binding (S5.8 slice 9; interim (D3), replaced by the assignment record (SEAM-11/12)): the
/// root-owned node.toml's `[frontend] ingress_group` and `frontend`, as the helper wrote them into this process's
/// drop-in. The only scope [`frontend_config_internal`] renders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrontendBinding {
    /// The bound ingress group.
    pub group: IngressGroupId,
    /// The bound frontend.
    pub frontend: Token,
}

/// The inner read of the internal op: its request ID and deadline, the chain `[System(cluster)]` of the agent's own
/// cluster (field 3; storage holds it to its own verified catalog), the bound group, and no principal, key or field 14.
fn inner_internal(
    request: &DispatchRequest,
    cluster: &nv_stx_types::id::ClusterId,
    group: IngressGroupId,
) -> DispatchRequest {
    DispatchRequest {
        request_id: request.request_id.clone(),
        operation: INNER_GET.to_owned(),
        target_chain: vec![dispatch::ScopeRef {
            kind: ScopeKind::System as i32,
            id: cluster.as_bytes().to_vec(),
        }],
        path_params: vec![PathParam {
            name: PARAM_INGRESS_GROUP_ID.to_owned(),
            value: group.to_text(),
        }],
        deadline_unix_ms: request.deadline_unix_ms,
        ..DispatchRequest::default()
    }
}

/// Whether `text` holds PEM material (a key or certificate inlined): the rendering must name paths only.
fn holds_pem(text: &str) -> bool {
    text.contains("-----BEGIN") || text.contains("PRIVATE KEY")
}

/// The closed internal op `ingress_group.frontend_config.internal` (section above): this node's bound frontend
/// rendered from the live ingress group, `{text, digest, revision}`.
#[must_use]
pub fn frontend_config_internal(
    request: &DispatchRequest,
    binding: Option<&FrontendBinding>,
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        // decode_request checked it; never reached
        return refuse(err::ERR_MALFORMED_MESSAGE, &[0; 16]);
    };
    // SEAM-14 INV-AUZ-15: the caller is the channel's authenticated peer, never a field; a principal is the routed
    // path's shape and is refused here (SEAM-14 owner ruling, nv-stx7, 20 Nov 2026 (S5.8 slice 9, option b))
    if request.principal.is_some() || request.principal_state_generation != 0 {
        tracing::warn!(
            actor = "agent",
            "cp-023: the internal frontend-config op with a principal; refused"
        );
        return refuse(auz::AUZ_DENIED, &id);
    }
    // SEAM-14 INV-AUZ-15: scope comes from authority only: a request naming any scope is concealed, never served
    if !request.target_chain.is_empty()
        || !request.path_params.is_empty()
        || !request.query.is_empty()
        || !request.body.is_empty()
    {
        tracing::warn!(
            actor = "agent",
            "cp-023: the internal frontend-config op named a scope; concealed"
        );
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    }
    // read-only: no key, no revision, no development stamp
    if request.idempotency.is_some() || request.if_match.is_some() || request.development_epoch != 0
    {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    }
    let Some(AuthorityScope::Cluster(cluster)) = request
        .authority
        .as_ref()
        .and_then(dispatch::AuthorityScope::to_domain)
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // fail closed: no binding, no rendering (no default, no first-frontend fallback)
    let Some(binding) = binding else {
        tracing::warn!(
            actor = "agent",
            "cp-023: the internal frontend-config op with no [frontend] binding; concealed"
        );
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    };
    let r = match forward.forward(&inner_internal(request, &cluster, binding.group)) {
        Forwarded::Answered(r) if r.status == 200 => r,
        Forwarded::Answered(r) => return r,
        Forwarded::NotSent | Forwarded::Unknown => {
            return refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id);
        }
    };
    let Read {
        group: g,
        ingress_revision,
        ..
    } = match decoded(&r, binding.group, &id) {
        Ok(r) => r,
        Err(r) => return r,
    };
    // interim (D3): a frontend the live record no longer lists is concealed, so a stale node.toml renders nothing
    if !g
        .frontends
        .iter()
        .any(|f| f.frontend_id == binding.frontend)
    {
        tracing::warn!(
            actor = "agent",
            revision = ingress_revision.get(),
            "cp-023: the bound frontend is not in the ingress group; concealed"
        );
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    }
    let (text, digest) = match rendered(&g, ingress_revision, &binding.frontend, &id) {
        Ok(x) => x,
        Err(r) => return r,
    };
    // the answer carries paths and fingerprints only: inlined key material is refused, never stripped
    if holds_pem(&text) {
        tracing::error!(
            actor = "agent",
            revision = ingress_revision.get(),
            "cp-023: a rendering held PEM material; refused"
        );
        return refuse(err::ERR_INTERNAL, &id);
    }
    tracing::info!(
        actor = "agent",
        revision = ingress_revision.get(),
        "cp-023: the internal frontend-config op served"
    );
    let body = serde_json::json!({
        "text": text,
        "digest": digest,
        // a generation in JSON is a decimal string (SEAM-02)
        "revision": ingress_revision.get().to_string(),
    });
    DispatchResponse {
        status: 200,
        body: body.to_string().into_bytes(),
        etag_revision: None,
        audit_ref: Vec::new(),
    }
}

/// `group` as the IngressGroup `0x0B` body CP-019 stores (the inverse of [`to_net`]). Its `revision` is a placeholder
/// (1): the SEAM-11 IngressRevision is server-owned, set by CP-019 in the write (1 on a create, the stored one + 1 on a
/// replace).
fn to_stored(g: &IngressGroupNet) -> IngressGroup {
    use nv_stx_metadata::records::ingress_group as md;
    IngressGroup {
        schema_version: u32::from(g.schema_version),
        group_id: g.group_id.as_bytes().to_vec(),
        revision: 1,
        endpoints: g
            .endpoints
            .iter()
            .map(|e| md::EndpointRoutes {
                endpoint_id: e.endpoint_id.as_bytes().to_vec(),
                aliases: e
                    .aliases
                    .iter()
                    .map(|a| md::RouteAlias {
                        name: a.name.as_str().to_owned(),
                        virtual_hosted: a.virtual_hosted,
                    })
                    .collect(),
            })
            .collect(),
        members: g
            .members
            .iter()
            .map(|m| md::MemberNet {
                name: m.name.as_str().to_owned(),
                node_id: m.node_id.as_bytes().to_vec(),
                s3: m.s3.to_string(),
                s3_proxied: m.s3_proxied.map(|a| a.to_string()).unwrap_or_default(),
                readiness_port: u32::from(m.readiness_port),
                weight: u32::from(m.weight),
                desired: match m.desired {
                    MemberDesired::Serve => StoredDesired::Serve,
                    MemberDesired::Drain => StoredDesired::Drain,
                    MemberDesired::Remove => StoredDesired::Remove,
                } as u32,
            })
            .collect(),
        weights: match g.weights {
            WeightMode::Equal => StoredWeights::Equal,
            WeightMode::Capacity => StoredWeights::Capacity,
        } as u32,
        slow_start_s: u32::from(g.slow_start_s),
        proxy_protocol: match g.proxy_protocol {
            ProxyProtocol::Off => StoredProxy::Off,
            ProxyProtocol::V2 => StoredProxy::V2,
        } as u32,
        frontends: g
            .frontends
            .iter()
            .map(|f| md::FrontendSpec {
                frontend_id: f.frontend_id.as_str().to_owned(),
                mode: match f.mode {
                    FrontendMode::Managed => StoredFrontendMode::Managed,
                    FrontendMode::CustomerManaged => StoredFrontendMode::CustomerManaged,
                } as u32,
                vips: f.vips.iter().map(ToString::to_string).collect(),
            })
            .collect(),
        drain_bound_s: g.drain_bound_s,
    }
}

/// (S5.8 slice 2) `PUT S/ingress-groups/{ingress_group_id}`: who and the target as the reads ([`target`]), no query,
/// fields 5, 9 and 14 (the agent fills them on this row; `If-Match` absent is `ERR_PRECONDITION_REQUIRED`, which the
/// agent answers as 428 first), then the body ([`parse_put_body`]: `MGT_FIELD_INVALID` naming the field's path, never
/// its value, or `NET_FRONTEND_RENDER_INVALID`), all before anything is sent. The inner `metadata.ingress_group.put`
/// carries the group as its 0x0340 body and field 5 as sent (`0` expected absent, `n` the record revision); CP-019's
/// 200 must carry the system stream's T2 head `AuditRef` ([`dispatch::check_system_audit`], SEAM-17 INV-MGT-12) and the
/// stored body, answered as the GET's JSON with the new ETag; otherwise, and for a forward with no answer, the result
/// is `ERR_OUTCOME_UNKNOWN` naming the caller's idempotency record (SEAM-20 INV-ERR-13).
fn put(
    request: &DispatchRequest,
    id: &[u8; 16],
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    let group = match target(request) {
        Ok(g) => g,
        Err(code) => return refuse(code, id),
    };
    if !request.query.is_empty() {
        return refuse(mgt::MGT_FIELD_INVALID, id);
    }
    let Some(fp) = request
        .idempotency
        .as_ref()
        .and_then(dispatch::IdempotencyBinding::fingerprint)
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    };
    if request.principal_state_generation == 0 {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    }
    let Some(expected) = request.if_match else {
        return refuse(err::ERR_PRECONDITION_REQUIRED, id);
    };
    let g = match parse_put_body(&group, &request.body) {
        Ok(g) => g,
        Err(e) => {
            tracing::info!(code = %e.code(), field = e.field().unwrap_or(""), "cp-023: an ingress-group body refused");
            return match e.field() {
                // the field's path, never its value
                Some(path) => {
                    dispatch::problem_response_detailed(e.code(), id, &format!("field {path}"))
                        .unwrap_or_else(|| refuse(e.code(), id))
                }
                None => refuse(e.code(), id),
            };
        }
    };
    let Ok(body) = nv_stx_metadata::records::publication::encode_body(&to_stored(&g)) else {
        tracing::error!("cp-023: a parsed ingress group does not encode as its 0x0B body");
        return refuse(err::ERR_INTERNAL, id);
    };
    let inner = DispatchRequest {
        operation: INNER_PUT.to_owned(),
        if_match: Some(expected),
        body,
        ..inner(request, group)
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) if r.status == 200 => {
            // SEAM-17 INV-MGT-12: the write's T2 audit event, in the system stream, committed with it
            if let Err(why) = dispatch::check_system_audit(&r) {
                tracing::error!(
                    ?why,
                    "cp-023: CP-019's ingress-group 200 has no T2 audit reference"
                );
                return unknown(id, &fp);
            }
            match decoded(&r, group, id) {
                Ok(w) => DispatchResponse {
                    status: 200,
                    body: group_json(&w).to_string().into_bytes(),
                    etag_revision: Some(w.record_revision),
                    audit_ref: r.audit_ref,
                },
                Err(_) => {
                    tracing::error!("cp-023: CP-019's ingress-group 200 has no stored body");
                    unknown(id, &fp)
                }
            }
        }
        Forwarded::Answered(r) if outcome_unknown(&r) => unknown(id, &fp),
        Forwarded::Answered(r) => r,
        // nothing was sent: nothing was written
        Forwarded::NotSent => refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id),
        Forwarded::Unknown => {
            tracing::warn!("cp-023: ingress-group write forwarded with no answer");
            unknown(id, &fp)
        }
    }
}

/// An unknown effect (SEAM-20 INV-ERR-13), naming the caller's own idempotency record, never CP-019's commit.
fn unknown(id: &[u8; 16], key_fingerprint: &[u8; 8]) -> DispatchResponse {
    dispatch::problem_response_reconciled(
        err::ERR_OUTCOME_UNKNOWN,
        id,
        Some(nv_stx_errors::map::problem::ProblemReconcile::idempotency(
            key_fingerprint,
        )),
    )
    .unwrap_or_else(|| refuse(err::ERR_OUTCOME_UNKNOWN, id))
}

/// Whether `r` is a problem whose effect is unknown.
fn outcome_unknown(r: &DispatchResponse) -> bool {
    serde_json::from_slice::<serde_json::Value>(&r.body)
        .is_ok_and(|p| p.get("effect").and_then(serde_json::Value::as_str) == Some("unknown"))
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
        OP_UPDATE => put(request, &id, forward),
        _ => refuse(err::ERR_UNSUPPORTED, &id),
    }
}

#[cfg(test)]
mod tests;
