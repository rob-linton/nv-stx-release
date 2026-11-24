//! The CP-023 provider process's side of `nvpv/1` (SEAM-16 §3.19.5; S1.18 slice 1): the environment the agent
//! writes through the unit, the socket-activation name of its listener (SEAM-19 §3.9 `nv-stx-provider@.socket`), and
//! the accept loop over [`nv_stx_provider_sdk::nvpv::serve`].
//!
//! `main` adopts the listener with `nv_stx_provider_sdk::activation::listener` ([`FD_NAME`]), the one rule set for a
//! socket-activated provider (SEAM-16 OD-EXT-36 (a)), then serves it with [`serve_listener`].

use std::fmt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nv_stx_mgmt_api::dispatch::{
    self, DispatchRequest, METHOD_FRONTEND_CONFIG_INTERNAL, METHOD_METADATA_DISPATCH, METHOD_ROUTE,
    OPERATION_FRONTEND_CONFIG_INTERNAL,
};
use nv_stx_provider_sdk::nvpv::{
    self, HandlerResult, ProviderHello, RequestError, Requester, ServeEnd, TickContext,
};

use crate::billing::intake::{self, Intake};

use crate::ingress_groups::FrontendBinding;
use crate::security_profile::{self, Forwarded, MetadataForward, TenantHomePrecheck};

/// The one family CP-023 offers in slice 1: `(id, major, minor)` (nv-stx6's ruling 1; SEAM-16 §3.19.5, CT-EXT-80).
/// The literal is what `xtask package-provider` reads from this file (`provider_nvx` tests); a test below ties it to
/// `nv_stx_mgmt_api::dispatch::{FAMILY_ID, FAMILY_MAJOR}`.
pub const FAMILY: (&str, u32, u32) = ("nv-stx.mgmt-handler.v1", 1, 0);

/// The admitted release digest, 64 lowercase hex characters, which the agent writes through the unit. The provider
/// echoes it in `HELLO` and never computes it itself (nv-stx6's ruling 2).
pub const ENV_RELEASE_DIGEST: &str = "NVSTX_PROVIDER_RELEASE_DIGEST";

/// The agent's uid, decimal: the only account whose sessions are served (`SO_PEERCRED`).
pub const ENV_HOST_UID: &str = "NVSTX_PROVIDER_HOST_UID";

/// (S5.8 slice 9) This node's `[frontend] ingress_group`, which the helper writes from the root-owned node.toml
/// (`nv_stx_config::bootstrap::CP023_ENV_FRONTEND_INGRESS_GROUP`; the literal is pinned to it by a test).
pub const ENV_FRONTEND_INGRESS_GROUP: &str = "NVSTX_CP023_FRONTEND_INGRESS_GROUP";

/// (S5.8 slice 9) This node's `[frontend] frontend`, as [`ENV_FRONTEND_INGRESS_GROUP`].
pub const ENV_FRONTEND_ID: &str = "NVSTX_CP023_FRONTEND_ID";

/// The `FileDescriptorName=` of the provider's `nvpv/1` socket.
pub const FD_NAME: &str = "nvpv";

/// sysexits(3) `EX_CONFIG`: every environment refusal (SEAM-19 §3.5: 78 is never restarted).
pub const EX_CONFIG: u8 = 78;

/// The status every `DISPATCH` answers in slice 1, where CP-023 has no routes yet (nv-stx6's ruling 4).
pub const NO_ROUTES_STATUS: &str = "ERR_FEATURE_PLANNED";

/// A refused environment: the variable and what is wrong with it. It never carries the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvError {
    /// The variable's name.
    pub variable: &'static str,
    /// What is wrong.
    pub reason: &'static str,
}

impl EnvError {
    /// The process exit status of this refusal: always [`EX_CONFIG`].
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        EX_CONFIG
    }
}

impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.variable, self.reason)
    }
}

impl std::error::Error for EnvError {}

const fn env_err(variable: &'static str, reason: &'static str) -> EnvError {
    EnvError { variable, reason }
}

/// What the provider serves with, from its environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderConfig {
    /// The admitted release digest it announces in `HELLO`.
    pub release_digest: [u8; 32],
    /// The agent's uid; a session from any other account is refused.
    pub host_uid: u32,
    /// (S5.8 slice 9) This node's frontend binding, the only scope the closed internal frontend-config op renders;
    /// `None` when the drop-in carries none (the op then refuses, fail closed).
    pub frontend: Option<FrontendBinding>,
}

impl ProviderConfig {
    /// Reads [`ENV_RELEASE_DIGEST`] and [`ENV_HOST_UID`] through `get` (the process environment in `main`).
    ///
    /// (S5.8 slice 9) Also [`ENV_FRONTEND_INGRESS_GROUP`] and [`ENV_FRONTEND_ID`]: both absent is no binding; both set
    /// is the binding.
    ///
    /// # Errors
    /// [`EnvError`] naming the variable: absent, a digest that is not 64 lowercase hex characters or is all zero, or
    /// a uid that is not a decimal `u32`; one frontend variable without the other, a group that is not a canonical
    /// `ig_` ID or a frontend that is not a SEAM-12 token.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self, EnvError> {
        let digest =
            get(ENV_RELEASE_DIGEST).ok_or_else(|| env_err(ENV_RELEASE_DIGEST, "is not set"))?;
        let release_digest =
            parse_digest(&digest).map_err(|reason| env_err(ENV_RELEASE_DIGEST, reason))?;
        let uid = get(ENV_HOST_UID).ok_or_else(|| env_err(ENV_HOST_UID, "is not set"))?;
        let host_uid = parse_decimal(&uid)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| env_err(ENV_HOST_UID, "must be a decimal u32"))?;
        let frontend = frontend_binding(get(ENV_FRONTEND_INGRESS_GROUP), get(ENV_FRONTEND_ID))?;
        Ok(Self {
            release_digest,
            host_uid,
            frontend,
        })
    }

    /// The `HELLO` this configuration announces: the one family, the release digest, and an empty service identity
    /// reference (an unadmitted bed provider; never authority, nv-stx6's ruling 3).
    #[must_use]
    pub fn hello(&self) -> ProviderHello {
        ProviderHello {
            release_digest: self.release_digest,
            families: vec![(FAMILY.0.to_owned(), FAMILY.1, FAMILY.2)],
            service_identity_ref: String::new(),
        }
    }
}

/// (S5.8 slice 9) The binding from the two variables' values: none when both are absent.
fn frontend_binding(
    group: Option<String>,
    frontend: Option<String>,
) -> Result<Option<FrontendBinding>, EnvError> {
    use nv_stx_net::haproxy::Token;
    use nv_stx_types::id::IngressGroupId;
    let (group, frontend) = match (group, frontend) {
        (None, None) => return Ok(None),
        (Some(g), Some(f)) => (g, f),
        (None, Some(_)) => return Err(env_err(ENV_FRONTEND_INGRESS_GROUP, "is not set")),
        (Some(_), None) => return Err(env_err(ENV_FRONTEND_ID, "is not set")),
    };
    let group = IngressGroupId::parse_text(&group)
        .ok()
        .filter(|g| g.to_text() == group)
        .ok_or_else(|| env_err(ENV_FRONTEND_INGRESS_GROUP, "must be a canonical ig_ ID"))?;
    let frontend =
        Token::new(&frontend).ok_or_else(|| env_err(ENV_FRONTEND_ID, "must be a SEAM-12 token"))?;
    Ok(Some(FrontendBinding { group, frontend }))
}

/// 64 lowercase hex characters, not all zero.
fn parse_digest(s: &str) -> Result<[u8; 32], &'static str> {
    const REASON: &str = "must be 64 lowercase hex characters";
    let b = s.as_bytes();
    if b.len() != 64 {
        return Err(REASON);
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (o, &[h, l]) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        let (Some(hi), Some(lo)) = (nibble(h), nibble(l)) else {
            return Err(REASON);
        };
        *o = (hi << 4) | lo;
    }
    // SEAM-16 INV-EXT-42: a zero release digest names no admitted release (nv-stx6's ruling 2)
    if out == [0u8; 32] {
        return Err("must not be all zero");
    }
    Ok(out)
}

/// ASCII digits only (no sign, space or empty string), as a `u64`.
fn parse_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The slice-1 answer to anything that is not a served route: [`NO_ROUTES_STATUS`] (nv-stx6's ruling 4; never
/// `ERR_UNSUPPORTED` or `ERR_FEATURE_DISABLED`).
///
/// # Errors
/// Always [`NO_ROUTES_STATUS`].
pub fn handle(_family: u16, _method: u16, _body: &[u8]) -> HandlerResult {
    Err(NO_ROUTES_STATUS)
}

/// How long one forward waits for the agent's `RESPONSE`; the SDK bounds it by the open `DISPATCH`'s own remaining
/// budget (SEAM-16 §3.19.5 "Host method `metadata.dispatch`" rule 3), so this is only the ceiling.
const NESTED_WAIT: Duration = Duration::from_secs(30);

/// One routed `DISPATCH` (KMS 2e (ii-a2)): method [`METHOD_ROUTE`] whose body is a `DispatchRequest` naming a served
/// operation goes to its handler, which may forward through `forward`; the answer is the encoded `DispatchResponse`.
/// Every other method or operation answers [`handle`]'s planned status, as in slice 1.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for a route body that does not decode; [`NO_ROUTES_STATUS`] for anything not served.
pub fn route(
    family: u16,
    method: u16,
    body: &[u8],
    forward: &dyn MetadataForward,
) -> HandlerResult {
    route_full(family, method, body, forward, None, &NoKmsRelay)
}

/// (S4.14) A relay client that posts nothing: every key route answers 503 (a process with no KMS endpoint or leaf).
#[derive(Debug)]
pub struct NoKmsRelay;

impl crate::kms_admin::KmsRelay for NoKmsRelay {
    fn post(&self, _: &[u8], _: Duration) -> Result<Vec<u8>, crate::kms_admin::PostFailure> {
        Err(crate::kms_admin::PostFailure::NoEndpoint)
    }
}

/// [`route`], with (S4.14) the cluster key routes posted through `relay` (`crate::kms_admin`). The field gate runs on
/// every routed request first: a `kms_admin` hop on any other route, or a key route without its own hop, is refused
/// before any handler runs.
///
/// # Errors
/// As [`route`].
pub fn route_with(
    family: u16,
    method: u16,
    body: &[u8],
    forward: &dyn MetadataForward,
    relay: &dyn crate::kms_admin::KmsRelay,
) -> HandlerResult {
    route_full(family, method, body, forward, None, relay)
}

/// [`route`] on a session whose process holds `binding` (S5.8 slice 9): also the closed internal op on
/// [`METHOD_FRONTEND_CONFIG_INTERNAL`] ([`internal`]).
///
/// # Errors
/// As [`route`]; and [`internal`]'s.
pub fn route_bound(
    family: u16,
    method: u16,
    body: &[u8],
    forward: &dyn MetadataForward,
    binding: Option<&FrontendBinding>,
) -> HandlerResult {
    route_full(family, method, body, forward, binding, &NoKmsRelay)
}

/// [`route_bound`] and [`route_with`] in one: the closed internal op for `binding` (S5.8 slice 9), and the cluster key
/// routes posted through `relay` (S4.14) behind the KMS hop's field gate.
///
/// # Errors
/// As [`route`]; and [`internal`]'s.
pub fn route_full(
    family: u16,
    method: u16,
    body: &[u8],
    forward: &dyn MetadataForward,
    binding: Option<&FrontendBinding>,
    relay: &dyn crate::kms_admin::KmsRelay,
) -> HandlerResult {
    if method == METHOD_FRONTEND_CONFIG_INTERNAL {
        return internal(body, forward, binding);
    }
    if method != METHOD_ROUTE {
        return handle(family, method, body);
    }
    let request = match dispatch::decode_request(body) {
        Ok(r) => r,
        Err(e) => {
            // SEAM-17 INV-MGT-42: (nv-stx3's ruling) a Param bound breached at this inner hop is an agent defect: the
            // field and the bound's name, never a value, and the malformed answer (no 422 here)
            if matches!(e, dispatch::DispatchRefusal::PathParams)
                && let Ok(raw) = <DispatchRequest as prost::Message>::decode(body)
                && let Err(b) = dispatch::params_breach(&raw.path_params, &raw.query)
            {
                tracing::warn!(
                    field = b.field.path(),
                    bound = b.bound,
                    "dispatch Param bounds breached (an agent defect); refused as malformed"
                );
            }
            return Err("ERR_MALFORMED_MESSAGE");
        }
    };
    // Rule (SEAM-16 provider egress, CP-023 KMS hop): the field gate, before any handler (R1b (3), (4))
    match crate::kms_admin::gate(&request) {
        Err(code) => {
            tracing::warn!(
                provider = "cp-023",
                code = code.name().unwrap_or("unregistered"),
                "routed request refused by the KMS hop gate"
            );
            let id = <[u8; 16]>::try_from(request.request_id.as_slice()).unwrap_or([0; 16]);
            return dispatch::problem_response(code, &id)
                .map(|r| prost::Message::encode_to_vec(&r))
                .ok_or("ERR_INTERNAL");
        }
        Ok(Some(_)) => {
            return Ok(prost::Message::encode_to_vec(
                &crate::kms_admin::route_forwarded(request, relay, forward),
            ));
        }
        Ok(None) => {}
    }
    // SEAM-14 INV-AUZ-15: the internal op is never routed (SEAM-14 owner ruling, nv-stx7, 20 Nov 2026 (S5.8 slice 9,
    // option b)): on the routed path it is any unserved operation
    if request.operation == OPERATION_FRONTEND_CONFIG_INTERNAL {
        tracing::warn!("cp-023: the internal frontend-config op on the routed path; refused");
        return handle(family, method, body);
    }
    // S6.23 M9-2: the cluster-membership routes (system principals only)
    if crate::membership::serves(&request.operation) {
        return Ok(prost::Message::encode_to_vec(&crate::membership::route(
            &request, forward,
        )));
    }
    // WP-D3-19 task 2: the tenant and namespace /limits routes
    if crate::limits::serves(&request.operation) {
        return Ok(prost::Message::encode_to_vec(&crate::limits::route(
            &request, forward,
        )));
    }
    // S4.20 P1b-3c1: the billing usage read, at the interval the product intake cuts (`Intake::new`, one hour)
    if request.operation == crate::billing::usage_route::OPERATION {
        return Ok(prost::Message::encode_to_vec(
            &crate::billing::usage_route::route(
                &request,
                forward,
                nv_stx_billing::ledger::LedgerInterval::RELEASE,
            ),
        ));
    }
    // S4.20 P3: the invoice draft, read and finalization (a super administrator's, the agent's System gate)
    if crate::billing::invoice_route::serves(&request.operation) {
        return Ok(prost::Message::encode_to_vec(
            &crate::billing::invoice_route::route(&request, forward),
        ));
    }
    // S4.20 P4a: the credit notes and payment records (a super administrator's, the agent's System gate)
    if crate::billing::document_route::serves(&request.operation) {
        return Ok(prost::Message::encode_to_vec(
            &crate::billing::document_route::route(&request, forward),
        ));
    }
    // S4.20 P4b2: the adjustments of a draft invoice and the usage reconciliations (a super administrator's)
    if crate::billing::adjustment_route::serves(&request.operation) {
        return Ok(prost::Message::encode_to_vec(
            &crate::billing::adjustment_route::route(&request, forward),
        ));
    }
    if crate::billing::reconcile_route::serves(&request.operation) {
        return Ok(prost::Message::encode_to_vec(
            &crate::billing::reconcile_route::route(&request, forward),
        ));
    }
    // S4.19 T3: the owner-only bucket ownership transfer
    if crate::bucket_ownership::serves(&request.operation) {
        return Ok(prost::Message::encode_to_vec(
            &crate::bucket_ownership::route(&request, forward),
        ));
    }
    // q143 PR 3: one bucket's integrity setting; the owner decision is CP-019's, behind the same pre-check
    if crate::bucket_integrity::serves(&request.operation) {
        return Ok(prost::Message::encode_to_vec(
            &crate::bucket_integrity::route(&request, &TenantHomePrecheck, forward),
        ));
    }
    // (SEAM-06 §3.15.5) the S/time-policy read and change
    if crate::time_policy::serves(&request.operation) {
        return Ok(prost::Message::encode_to_vec(&crate::time_policy::route(
            &request, forward,
        )));
    }
    // S5.8 slice 1 part F: the S/ingress-groups reads
    if crate::ingress_groups::serves(&request.operation) {
        return Ok(prost::Message::encode_to_vec(
            &crate::ingress_groups::route(&request, forward),
        ));
    }
    // SEAM-14 INV-AUZ-62: the production pre-check; the owner decision is CP-019's (security_profile module docs)
    let answer = match request.operation.as_str() {
        // SEAM-14 INV-AUZ-62: the production pre-check; the owner decision is CP-019's (security_profile module docs)
        security_profile::OPERATION => {
            security_profile::update(&request, &TenantHomePrecheck, forward)
        }
        crate::role_bindings::CREATE_OPERATION => {
            crate::role_bindings::create(&request, &TenantHomePrecheck, forward)
        }
        crate::role_bindings::REVOKE_OPERATION => {
            crate::role_bindings::revoke(&request, &TenantHomePrecheck, forward)
        }
        // S4.3 slices (a)+(b): one bounded key rewrap step (the key-admin decision is CP-019's, keys_rewrap docs)
        crate::keys_rewrap::OPERATION => crate::keys_rewrap::rewrap(&request, forward),
        // (S4.2-C) the System super-admin grant: a system-home pre-check, then CP-019's in-transaction decision
        crate::system_role_bindings::OPERATION => {
            crate::system_role_bindings::create(&request, forward)
        }
        // (S3.6 slice 1a) the tenant create: a system-home pre-check, then CP-019's in-transaction decision
        crate::tenant_create::OPERATION => crate::tenant_create::create(&request, forward),
        crate::jobs::OPERATION => crate::jobs::create(&request, &TenantHomePrecheck, forward),
        // (S3.6 slice 1b) the tenant namespace create: the same pre-check, then CP-019's in-transaction decision
        crate::tenant_namespace_create::OPERATION => {
            crate::tenant_namespace_create::create(&request, forward)
        }
        // (S3.6 slice 2) a tenant user and its first S3 key: a system-home pre-check, then storage's System decision
        crate::tenant_users::OPERATION => crate::tenant_users::create(&request, forward),
        // (S4.10 P2 (b)) a tenant user's credential reset: a system-home pre-check, then CP-019's decision
        crate::credential_reset_issue::OPERATION => {
            crate::credential_reset_issue::create(&request, forward)
        }
        // (S3.6 slice 3) one more S3 key of an existing tenant user: a system-home pre-check, then storage's decision
        crate::tenant_user_credentials::OPERATION => {
            crate::tenant_user_credentials::create(&request, forward)
        }
        // (S3.6 slice 4) the revoke of one S3 key of a tenant user: a system-home pre-check, then storage's decision
        crate::tenant_user_credential_revoke::OPERATION => {
            crate::tenant_user_credential_revoke::revoke(&request, forward)
        }
        // S2.7 task 3 slice 1: the bucket owner's binding create (owner decision CP-019's, plugin_binding module docs)
        crate::plugin_binding::OPERATION => crate::plugin_binding::create(&request, forward),
        // S2.7 task 3 slice 3: the bucket owner's binding enable and disable (decided by CP-019, the same docs)
        crate::plugin_binding::ENABLE_OPERATION => {
            crate::plugin_binding::change(&request, forward, crate::plugin_binding::Verb::Enable)
        }
        crate::plugin_binding::DISABLE_OPERATION => {
            crate::plugin_binding::change(&request, forward, crate::plugin_binding::Verb::Disable)
        }
        // S2.7 task 3 slice 4: the bucket owner's binding config read and change (decided by CP-019, the same docs)
        crate::plugin_binding::CONFIG_GET_OPERATION => {
            crate::plugin_binding::config_get(&request, forward)
        }
        crate::plugin_binding::CONFIG_UPDATE_OPERATION => crate::plugin_binding::change(
            &request,
            forward,
            crate::plugin_binding::Verb::ConfigUpdate,
        ),
        // S2.9 G3: the bucket owner's binding config options query (resolved by storage, the same docs)
        crate::plugin_binding::CONFIG_OPTIONS_OPERATION => {
            crate::plugin_binding::config_options(&request, forward)
        }
        // the bucket owner's read of one binding (decided by CP-019, the same docs)
        crate::plugin_binding::GET_OPERATION => crate::plugin_binding::get(&request, forward),
        // S2.7 task 3 slice 1: the tenant root's installation create (decided by CP-019, tenant_installation docs)
        crate::tenant_installation::OPERATION => {
            crate::tenant_installation::create(&request, forward)
        }
        // S2.7 task 3 lend: the tenant root's installation enable and disable (decided by CP-019, the same docs)
        crate::tenant_installation::ENABLE_OPERATION => crate::tenant_installation::change(
            &request,
            forward,
            crate::tenant_installation::Verb::Enable,
        ),
        crate::tenant_installation::DISABLE_OPERATION => crate::tenant_installation::change(
            &request,
            forward,
            crate::tenant_installation::Verb::Disable,
        ),
        // S3.6 task 1: the tenant root's installation get and list (decided by CP-019, tenant_installation docs)
        crate::tenant_installation::GET_OPERATION | crate::tenant_installation::LIST_OPERATION => {
            crate::tenant_installation::read(&request, forward)
        }
        // S4.19 task 1: the tenant root's own tenant, get and list (decided by CP-019, tenants module docs)
        crate::tenants::GET_OPERATION | crate::tenants::LIST_OPERATION => {
            crate::tenants::read(&request, forward)
        }
        // S4.19 task 1 slice 2: a namespace's buckets, get and list (decided by CP-019, namespace_buckets module docs)
        crate::namespace_buckets::GET_OPERATION | crate::namespace_buckets::LIST_OPERATION => {
            crate::namespace_buckets::read(&request, forward)
        }
        // S4.19 task 1 slice 3: a tenant's users, get and list (decided by CP-019, tenant_users module docs)
        crate::tenant_user_reads::GET_OPERATION | crate::tenant_user_reads::LIST_OPERATION => {
            crate::tenant_user_reads::read(&request, forward)
        }
        // S4.19 task 1 slice 4: a tenant's namespaces, list and get (decided by CP-019, tenant_namespaces module docs)
        crate::tenant_namespaces::LIST_OPERATION | crate::tenant_namespaces::GET_OPERATION => {
            crate::tenant_namespaces::read(&request, forward)
        }
        _ => return handle(family, method, body),
    };
    Ok(prost::Message::encode_to_vec(&answer))
}

/// The closed internal path ([`METHOD_FRONTEND_CONFIG_INTERNAL`], S5.8 slice 9): exactly one operation,
/// [`OPERATION_FRONTEND_CONFIG_INTERNAL`], answered by [`crate::ingress_groups::frontend_config_internal`] for
/// `binding`. The session's peer is the agent (`SO_PEERCRED`, checked before `HELLO` by
/// [`nvpv::serve_session`]); no principal arrives here, so every other operation is refused.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for a body that does not decode; `ERR_UNSUPPORTED` for any other operation.
fn internal(
    body: &[u8],
    forward: &dyn MetadataForward,
    binding: Option<&FrontendBinding>,
) -> HandlerResult {
    let Ok(request) = dispatch::decode_request(body) else {
        return Err("ERR_MALFORMED_MESSAGE");
    };
    // SEAM-14 INV-AUZ-15: one closed, read-only operation on this path; nothing else without a principal
    if request.operation != OPERATION_FRONTEND_CONFIG_INTERNAL {
        tracing::warn!("cp-023: another operation on the internal path; refused");
        return Err("ERR_UNSUPPORTED");
    }
    Ok(prost::Message::encode_to_vec(
        &crate::ingress_groups::frontend_config_internal(&request, binding, forward),
    ))
}

/// The forward of the inner request over this session: the agent's host method `0x0101` `metadata.dispatch`, nested
/// in the open `DISPATCH`. The agent answers `""` with CP-019's encoded `DispatchResponse`; a status it gives without
/// sending anything (`ERR_DEPENDENCY_UNAVAILABLE`, `ERR_UNSUPPORTED`, `ERR_LIMIT_EXCEEDED`), or a request that never
/// left this process, is [`Forwarded::NotSent`]; anything else (`ERR_OUTCOME_UNKNOWN`, a timeout, a session that
/// ended, an answer that does not decode) is [`Forwarded::Unknown`].
struct HostForward<'a> {
    requester: &'a Requester,
    family: u16,
}

impl MetadataForward for HostForward<'_> {
    fn forward(&self, inner: &DispatchRequest) -> Forwarded {
        let body = prost::Message::encode_to_vec(inner);
        match self
            .requester
            .request(self.family, METHOD_METADATA_DISPATCH, &body, NESTED_WAIT)
        {
            Ok(r) if r.status.is_empty() => match dispatch::decode_response(&r.body) {
                Ok(a) => Forwarded::Answered(a),
                Err(_) => Forwarded::Unknown,
            },
            Ok(r) if NOT_SENT.contains(&r.status.as_str()) => Forwarded::NotSent,
            Ok(_) => Forwarded::Unknown,
            Err(RequestError::NoSession | RequestError::UnknownFamily | RequestError::TooLarge) => {
                Forwarded::NotSent
            }
            Err(_) => Forwarded::Unknown,
        }
    }
}

/// The agent's `RESPONSE` statuses that mean the inner request reached no storage.
const NOT_SENT: [&str; 3] = [
    "ERR_DEPENDENCY_UNAVAILABLE",
    "ERR_UNSUPPORTED",
    "ERR_LIMIT_EXCEEDED",
];

/// CP-023's side of one agent session: [`route`] for each `DISPATCH`, forwarding through the session's [`Requester`],
/// and (S4.20 P1b-3b2) the billing [`intake`] for each host tick.
pub struct RouteSession {
    requester: Requester,
    /// (S4.14) The KMS card's relay client for the cluster key routes.
    relay: std::sync::Arc<dyn crate::kms_admin::KmsRelay>,
    /// (S5.8 slice 9) The process's frontend binding, for the closed internal op.
    frontend: Option<FrontendBinding>,
    intake: Intake,
}

impl fmt::Debug for RouteSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteSession")
            .field("requester", &self.requester)
            .field("frontend", &self.frontend)
            .field("intake", &self.intake)
            .finish_non_exhaustive()
    }
}

impl RouteSession {
    /// A session forwarding through `requester` (the one [`nvpv::serve_session`] serves), posting no KMS hop.
    #[must_use]
    pub fn new(requester: Requester) -> Self {
        Self::with_relay(requester, std::sync::Arc::new(NoKmsRelay))
    }

    /// (S4.14) [`RouteSession::new`], posting the cluster key routes through `relay`.
    #[must_use]
    pub fn with_relay(
        requester: Requester,
        relay: std::sync::Arc<dyn crate::kms_admin::KmsRelay>,
    ) -> Self {
        Self {
            requester,
            relay,
            frontend: None,
            intake: Intake::new(),
        }
    }

    /// The same session, holding `frontend` for the closed internal op (S5.8 slice 9).
    #[must_use]
    pub fn with_frontend(mut self, frontend: Option<FrontendBinding>) -> Self {
        self.frontend = frontend;
        self
    }
}

impl nvpv::Session for RouteSession {
    fn dispatch(&mut self, family: u16, method: u16, body: &[u8]) -> HandlerResult {
        let forward = HostForward {
            requester: &self.requester,
            family,
        };
        route_full(
            family,
            method,
            body,
            &forward,
            self.frontend.as_ref(),
            &*self.relay,
        )
    }

    /// (S4.20 P1b-3b2) One host tick: the billing intake, its nested calls through `requester` inside the open tick.
    fn tick(&mut self, ctx: &TickContext<'_>, requester: &Requester) -> HandlerResult {
        let Ok(request) = <DispatchRequest as prost::Message>::decode(ctx.body) else {
            return Err("ERR_MALFORMED_MESSAGE");
        };
        if request.operation != dispatch::OPERATION_PROVIDER_TICK {
            return Err("ERR_MALFORMED_MESSAGE");
        }
        let forward = HostForward {
            requester,
            family: ctx.family,
        };
        intake::tick(&mut self.intake, &request, &forward);
        Ok(Vec::new())
    }

    fn config_apply(&mut self, _family: u16, generation: u64, _body: &[u8]) {
        tracing::warn!(
            provider = "cp-023",
            generation,
            "CONFIG_APPLY ignored: CP-023 has no configuration"
        );
    }
}

/// Serves `nvpv/1` sessions on `listener`, one connection at a time, until `stop` is set. Each accepted stream gets
/// [`nvpv::serve`] with this configuration's `HELLO`, the agent's uid and [`handle`]; when a session ends the loop
/// waits for the next connection. A refused session (another account, a protocol error) is logged and the loop goes
/// on. `stop` is checked before and after every accept, so a caller sets it and then connects once to wake the loop.
/// Returns the number of sessions it ran.
pub fn serve_listener(listener: &UnixListener, cfg: &ProviderConfig, stop: &AtomicBool) -> u64 {
    serve_listener_with(
        listener,
        cfg,
        stop,
        &(std::sync::Arc::new(NoKmsRelay) as std::sync::Arc<dyn crate::kms_admin::KmsRelay>),
    )
}

/// (S4.14) [`serve_listener`], posting the cluster key routes through `relay` (`main` builds
/// [`crate::kms_admin::MtlsRelay::from_env`]).
pub fn serve_listener_with(
    listener: &UnixListener,
    cfg: &ProviderConfig,
    stop: &AtomicBool,
    relay: &std::sync::Arc<dyn crate::kms_admin::KmsRelay>,
) -> u64 {
    let mut sessions = 0u64;
    while !stop.load(Ordering::SeqCst) {
        let mut stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::warn!(provider = "cp-023", error = %e, "nvpv/1: accept failed");
                // a persistent failure (EMFILE) must not spin
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if stop.load(Ordering::SeqCst) {
            break;
        }
        sessions = sessions.saturating_add(1);
        serve_one_with(&mut stream, cfg, relay);
    }
    sessions
}

/// Serves one `nvpv/1` session on an accepted `stream` (the body of [`serve_listener`]'s loop): this
/// configuration's `HELLO`, the agent's uid and [`handle`]. The end, or the refusal, is logged.
pub fn serve_one(stream: &mut UnixStream, cfg: &ProviderConfig) {
    serve_one_with(
        stream,
        cfg,
        &(std::sync::Arc::new(NoKmsRelay) as std::sync::Arc<dyn crate::kms_admin::KmsRelay>),
    );
}

/// (S4.14) [`serve_one`], posting the cluster key routes through `relay`.
pub fn serve_one_with(
    stream: &mut UnixStream,
    cfg: &ProviderConfig,
    relay: &std::sync::Arc<dyn crate::kms_admin::KmsRelay>,
) {
    // SEAM-16 INV-EXT-85: serve reads SO_PEERCRED only in the initial pid namespace (no PrivatePIDs, nv-stx6's
    // ruling 5) and refuses another account before sending anything
    // KMS 2e (ii-a2): routed requests, with the host method the security-profile route forwards through
    let requester = Requester::new();
    let mut session = RouteSession::with_relay(requester.clone(), std::sync::Arc::clone(relay))
        .with_frontend(cfg.frontend.clone());
    match nvpv::serve_session(
        stream,
        &cfg.hello(),
        Some(cfg.host_uid),
        &mut session,
        &requester,
    ) {
        Ok(end) => {
            let end = match end {
                ServeEnd::Shutdown => "shutdown",
                ServeEnd::HostClosed => "host_closed",
                ServeEnd::HostError(_) => "host_error",
            };
            tracing::info!(provider = "cp-023", end, "nvpv/1 session ended");
        }
        Err(e) => {
            tracing::warn!(provider = "cp-023", error = ?e, "nvpv/1 session refused");
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
