//! One ingress group's network desired state ([`IngressGroupNet`], SEAM-12 §3.9, schema 1) and the pure mapping from it
//! to the HAProxy [`FrontendModel`] one of its frontends renders (§3.10.2; WP-D4-08 task 1, S5.8 slice 1).
//!
//! Slice 1 (nv-stx8, SEAM-12 co-owner, 15 November 2026): main has no endpoint record carrying `Exposure` and no
//! resolver from a member's `ListenerRef` to an address, so schema 1 carries what a rendering needs. Each frontend
//! carries its VIPs (for the per-endpoint `Exposure::Frontend.vips`), each member its resolved S3 and readiness
//! addresses, and each endpoint its SNI aliases. When the endpoint registry lands these become references (schema 2).
//!
//! [`frontend_model`] is pure:
//! - every VIP of the named frontend is one listener, routing every alias of every endpoint of the group;
//! - every endpoint is one backend, named by the caller's opaque [`BackendName`] (INV-NET-27: the caller derives it,
//!   so no tenant or namespace ID reaches the file);
//! - each backend lists every member not being removed (a draining member stays listed: drain is never a weight);
//! - weights are equal unless the group asks for capacity weights.
//!
//! [`render`](crate::haproxy::render) and [`lint`](crate::haproxy::lint) then judge the model as for any other.

use core::net::SocketAddr;

use nv_stx_errors::{ErrorCode, net};
use nv_stx_types::generation::IngressRevision;
use nv_stx_types::id::{EndpointId, IngressGroupId, NodeId};

use crate::endpoint::AliasName;
use crate::haproxy::{
    BackendModel, BackendName, CheckModel, FrontendListener, FrontendModel, RenderError,
    ServerModel, SniRoute, Token, WEIGHTS,
};

/// The schema this module reads and writes.
pub const SCHEMA_VERSION: u16 = 1;
/// The default slow start (§3.9 `slow_start_s`).
pub const DEFAULT_SLOW_START_S: u16 = 60;
/// The default and the largest drain bound (§3.9 `drain_bound_s`).
pub const DEFAULT_DRAIN_BOUND_S: u32 = 120;
/// The largest drain bound.
pub const MAX_DRAIN_BOUND_S: u32 = 900;
/// The equal weight every member renders with under [`WeightMode::Equal`].
pub const EQUAL_WEIGHT: u16 = 100;
/// The largest ratio between the heaviest and the lightest capacity weight (§3.9: max/min ≤ 4).
pub const MAX_WEIGHT_RATIO: u16 = 4;
/// Bounds on one group (slice 1).
pub const MAX_MEMBERS: usize = 64;
/// The most endpoints one group serves.
pub const MAX_ENDPOINTS: usize = 256;
/// The most aliases one endpoint has (§3.8: 1..=16).
pub const MAX_ALIASES: usize = 16;
/// The most frontends one group has.
pub const MAX_FRONTENDS: usize = 16;
/// The most VIPs one frontend binds.
pub const MAX_VIPS: usize = 16;

/// How members are weighted (§3.9 `weights`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WeightMode {
    /// Every member at [`EQUAL_WEIGHT`] (the default).
    Equal,
    /// Each member's own capacity weight, in [`WEIGHTS`], max/min ≤ [`MAX_WEIGHT_RATIO`].
    Capacity,
}

/// Whether members receive a PROXY v2 header (§3.9 `proxy_protocol`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyProtocol {
    /// Plain TCP to each member's `lb.s3`.
    Off,
    /// PROXY v2 to each member's `lb.s3.proxied`.
    V2,
}

/// A member's desired state (§3.9 `MemberDesired`, the projection of SEAM-11 `IngressMember.drain`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberDesired {
    /// Serving.
    Serve,
    /// Draining: still listed, so its open connections finish (INV-NET-14).
    Drain,
    /// Being removed: not rendered.
    Remove,
}

/// Who applies a frontend's rendering (§3.10.4; OD-NET-01).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrontendMode {
    /// The agent reconciler on the frontend host applies it.
    Managed,
    /// The customer pulls `S/ingress-groups/{id}/frontend-config` and applies it.
    CustomerManaged,
}

/// One frontend (§3.9 `frontends[]`; slice 1 adds its VIPs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrontendSpec {
    /// The frontend's label (`fe-01`).
    pub frontend_id: Token,
    /// Who applies it.
    pub mode: FrontendMode,
    /// The VIP:port pairs it binds, 1..=[`MAX_VIPS`].
    pub vips: Vec<SocketAddr>,
}

/// One SNI alias an endpoint answers on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteAlias {
    /// The alias.
    pub name: AliasName,
    /// Whether `*.{alias}` (virtual-hosted buckets) routes too.
    pub virtual_hosted: bool,
}

/// One endpoint the group serves, with its aliases (slice 1; the endpoint record's in schema 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointRoutes {
    /// The endpoint.
    pub endpoint_id: EndpointId,
    /// Its aliases, 1..=[`MAX_ALIASES`].
    pub aliases: Vec<RouteAlias>,
}

/// One member (§3.9 `MemberNet`, with resolved addresses in slice 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberNet {
    /// The opaque server name rendered (`m_a1`).
    pub name: Token,
    /// The member's node.
    pub node_id: NodeId,
    /// Its `lb.s3` address.
    pub s3: SocketAddr,
    /// Its `lb.s3.proxied` address, required when the group sends PROXY v2.
    pub s3_proxied: Option<SocketAddr>,
    /// Its `lb.readiness` port (SEAM-12 §3.3 0x0012, default 7444).
    pub readiness_port: u16,
    /// Its capacity weight, used only under [`WeightMode::Capacity`].
    pub weight: u16,
    /// Serve, drain or remove.
    pub desired: MemberDesired,
}

/// One ingress group's network desired state (§3.9 `IngressGroupNet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngressGroupNet {
    /// [`SCHEMA_VERSION`].
    pub schema_version: u16,
    /// The group (SEAM-11 `IngressGroup.group_id`).
    pub group_id: IngressGroupId,
    /// The endpoints it serves.
    pub endpoints: Vec<EndpointRoutes>,
    /// Its members.
    pub members: Vec<MemberNet>,
    /// How members are weighted.
    pub weights: WeightMode,
    /// Slow-start seconds after a member rises.
    pub slow_start_s: u16,
    /// Whether members receive PROXY v2.
    pub proxy_protocol: ProxyProtocol,
    /// Its frontends.
    pub frontends: Vec<FrontendSpec>,
    /// The drain bound, at most [`MAX_DRAIN_BOUND_S`].
    pub drain_bound_s: u32,
}

/// The readiness check's settings that are not the group's own (OD-NET-02).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckPolicy {
    /// The readiness pool in the probe path.
    pub pool: Token,
    /// Seconds between checks.
    pub inter_s: u16,
    /// Failed checks before a member falls.
    pub fall: u8,
    /// Passed checks before a member rises.
    pub rise: u8,
}

/// Why a group does not map to a model (`NET_FRONTEND_RENDER_INVALID`); nothing is rendered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModelError {
    /// A schema other than [`SCHEMA_VERSION`].
    SchemaVersion,
    /// A list over its bound, an endpoint with no alias, or a drain bound over [`MAX_DRAIN_BOUND_S`].
    Bounds,
    /// The group has no frontend of that name.
    UnknownFrontend,
    /// The frontend binds no VIP.
    NoVips,
    /// The group serves no endpoint.
    NoEndpoints,
    /// Every member is being removed (or there is none).
    NoServingMember,
    /// PROXY v2 is on and a listed member has no `lb.s3.proxied` address.
    ProxiedAddressMissing,
    /// A capacity weight outside [`WEIGHTS`], or a max/min ratio over [`MAX_WEIGHT_RATIO`].
    Weight,
    /// Listed members disagree on the readiness port (the check names one port).
    ReadinessPort,
    /// The model was built and [`render`](crate::haproxy::render) refused it.
    Render(RenderError),
}

impl ModelError {
    /// The registered code.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        net::NET_FRONTEND_RENDER_INVALID
    }
}

fn bounded(g: &IngressGroupNet) -> bool {
    g.members.len() <= MAX_MEMBERS
        && g.endpoints.len() <= MAX_ENDPOINTS
        && g.frontends.len() <= MAX_FRONTENDS
        && g.frontends.iter().all(|f| f.vips.len() <= MAX_VIPS)
        && g.endpoints
            .iter()
            .all(|e| (1..=MAX_ALIASES).contains(&e.aliases.len()))
        && g.drain_bound_s <= MAX_DRAIN_BOUND_S
}

/// The [`FrontendModel`] frontend `frontend` of group `g` renders at `revision` (module docs). `backend_name` derives
/// each endpoint's opaque backend name (an HMAC the caller keys).
///
/// # Errors
/// A [`ModelError`]; nothing is built.
pub fn frontend_model(
    g: &IngressGroupNet,
    revision: IngressRevision,
    frontend: &Token,
    backend_name: impl Fn(&EndpointId) -> BackendName,
    check: &CheckPolicy,
) -> Result<FrontendModel, ModelError> {
    if g.schema_version != SCHEMA_VERSION {
        return Err(ModelError::SchemaVersion);
    }
    if !bounded(g) {
        return Err(ModelError::Bounds);
    }
    let fe = g
        .frontends
        .iter()
        .find(|f| &f.frontend_id == frontend)
        .ok_or(ModelError::UnknownFrontend)?;
    if fe.vips.is_empty() {
        return Err(ModelError::NoVips);
    }
    if g.endpoints.is_empty() {
        return Err(ModelError::NoEndpoints);
    }
    let listed: Vec<&MemberNet> = g
        .members
        .iter()
        .filter(|m| m.desired != MemberDesired::Remove)
        .collect();
    let first = listed.first().ok_or(ModelError::NoServingMember)?;
    let readiness_port = first.readiness_port;
    if listed.iter().any(|m| m.readiness_port != readiness_port) {
        return Err(ModelError::ReadinessPort);
    }
    if g.weights == WeightMode::Capacity {
        let (lo, hi) = listed.iter().fold((u16::MAX, 0), |(lo, hi), m| {
            (lo.min(m.weight), hi.max(m.weight))
        });
        if !WEIGHTS.contains(&lo)
            || !WEIGHTS.contains(&hi)
            || hi > lo.saturating_mul(MAX_WEIGHT_RATIO)
        {
            return Err(ModelError::Weight);
        }
    }
    let proxy_v2 = g.proxy_protocol == ProxyProtocol::V2;
    let servers = listed
        .iter()
        .map(|m| {
            let addr = if proxy_v2 {
                m.s3_proxied.ok_or(ModelError::ProxiedAddressMissing)?
            } else {
                m.s3
            };
            let weight = match g.weights {
                WeightMode::Equal => EQUAL_WEIGHT,
                WeightMode::Capacity => m.weight,
            };
            Ok(ServerModel {
                name: m.name.clone(),
                addr,
                weight,
                proxy_v2,
            })
        })
        .collect::<Result<Vec<_>, ModelError>>()?;
    let backends: Vec<BackendModel> = g
        .endpoints
        .iter()
        .map(|e| BackendModel {
            name: backend_name(&e.endpoint_id),
            servers: servers.clone(),
        })
        .collect();
    let routes: Vec<SniRoute> = g
        .endpoints
        .iter()
        .flat_map(|e| {
            let backend = backend_name(&e.endpoint_id);
            e.aliases.iter().map(move |a| SniRoute {
                alias: a.name.clone(),
                virtual_hosted: a.virtual_hosted,
                backend: backend.clone(),
            })
        })
        .collect();
    let listeners = fe
        .vips
        .iter()
        .map(|vip| FrontendListener {
            bind: *vip,
            routes: routes.clone(),
        })
        .collect();
    Ok(FrontendModel {
        revision,
        frontend: fe.frontend_id.clone(),
        listeners,
        backends,
        check: CheckModel {
            // SEAM-12 INV-NET-10 OD-NET-02: the check presents this group's readiness client certificate
            group: g.group_id,
            pool: check.pool.clone(),
            port: readiness_port,
            inter_s: check.inter_s,
            fall: check.fall,
            rise: check.rise,
            slowstart_s: g.slow_start_s,
        },
    })
}

/// [`frontend_model`], then [`render`](crate::haproxy::render): the text frontend `frontend` of `g` applies, or why
/// nothing is delivered (INV-NET-07: a refused or lint-failing rendering is never delivered).
///
/// # Errors
/// A [`ModelError`], [`ModelError::Render`] carrying the renderer's refusal.
pub fn render_frontend(
    g: &IngressGroupNet,
    revision: IngressRevision,
    frontend: &Token,
    backend_name: impl Fn(&EndpointId) -> BackendName,
    check: &CheckPolicy,
) -> Result<crate::haproxy::RenderedConfig, ModelError> {
    let m = frontend_model(g, revision, frontend, backend_name, check)?;
    crate::haproxy::render(&m).map_err(ModelError::Render)
}

#[cfg(test)]
mod tests;
