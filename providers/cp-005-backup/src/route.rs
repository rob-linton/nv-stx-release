//! S4.18 B4 step 7: CP-005's side of its management session with nv-stx-agent (`nv-stx.mgmt-handler.v1` on
//! `provider-mgmt/cp-005/mgmt.sock`; SEAM-16 §3.19.5, SEAM-17 §3.2.1): the agent's routed `DISPATCH` of a cluster
//! `ProductDispatch(Backup)` row goes to its handler, which may forward one inner request to storage through the
//! agent's host method `0x0101` `metadata.dispatch`.
//!
//! The shape is CP-023's (`providers/cp-023-admin/src/provider.rs` and `security_profile.rs`: `RouteSession`,
//! `MetadataForward`, `Forwarded`), copied rather than shared, like this crate's accept loops; hoisting it into
//! `nv-stx-provider-sdk` is a SEAM-16 follow-up.
//!
//! Served operations: `namespaces.backup_policies.create` ([`crate::backup_policies`]). Every other method or
//! operation answers [`crate::provider::NO_METHOD_STATUS`], as before this slice.

use std::time::Duration;

use nv_stx_mgmt_api::dispatch::{
    self, DispatchRequest, DispatchResponse, METHOD_METADATA_DISPATCH, METHOD_ROUTE,
};
use nv_stx_provider_sdk::nvpv::{self, HandlerResult, RequestError, Requester};

use crate::backup_policies;
use crate::provider::NO_METHOD_STATUS;

/// What became of one forward of an inner request.
#[derive(Debug)]
pub enum Forwarded {
    /// Storage answered (any status).
    Answered(DispatchResponse),
    /// It was refused or failed before it reached storage: nothing can have been written.
    NotSent,
    /// It was sent and no answer came: the write may or may not have committed.
    Unknown,
}

/// The agent's host method that carries an inner request to storage (SEAM-16 0x0101 `metadata.dispatch`).
pub trait MetadataForward {
    /// Forwards `inner` once.
    fn forward(&self, inner: &DispatchRequest) -> Forwarded;
}

/// How long one forward waits for the agent's `RESPONSE`; the SDK bounds it by the open `DISPATCH`'s own remaining
/// budget (SEAM-16 §3.19.5 "Host method `metadata.dispatch`" rule 3), so this is only the ceiling.
const NESTED_WAIT: Duration = Duration::from_secs(30);

/// The agent's `RESPONSE` statuses that mean the inner request reached no storage.
const NOT_SENT: [&str; 3] = [
    "ERR_DEPENDENCY_UNAVAILABLE",
    "ERR_UNSUPPORTED",
    "ERR_LIMIT_EXCEEDED",
];

/// One routed `DISPATCH`: method [`METHOD_ROUTE`] whose body is a `DispatchRequest` naming a served operation goes to
/// its handler, which may forward through `forward`; the answer is the encoded `DispatchResponse`. Every other method
/// or operation answers [`NO_METHOD_STATUS`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for a route body that does not decode; [`NO_METHOD_STATUS`] for anything not served.
pub fn route(
    _family: u16,
    method: u16,
    body: &[u8],
    forward: &dyn MetadataForward,
) -> HandlerResult {
    if method != METHOD_ROUTE {
        return Err(NO_METHOD_STATUS);
    }
    let Ok(request) = dispatch::decode_request(body) else {
        return Err("ERR_MALFORMED_MESSAGE");
    };
    let answer = match request.operation.as_str() {
        backup_policies::OPERATION => backup_policies::create(&request, forward),
        _ => return Err(NO_METHOD_STATUS),
    };
    Ok(prost::Message::encode_to_vec(&answer))
}

/// The forward of an inner request over this session: the agent's host method `0x0101`, nested in the open
/// `DISPATCH`. The agent answers `""` with storage's encoded `DispatchResponse`; a status it gives without sending
/// anything, or a request that never left this process, is [`Forwarded::NotSent`]; anything else (`ERR_OUTCOME_UNKNOWN`,
/// a timeout, a session that ended, an answer that does not decode) is [`Forwarded::Unknown`].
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

/// CP-005's side of one agent management session: [`route`] for each `DISPATCH`, forwarding through the session's
/// [`Requester`].
#[derive(Debug)]
pub struct RouteSession {
    requester: Requester,
}

impl RouteSession {
    /// A session forwarding through `requester` (the one [`nvpv::serve_session`] serves).
    #[must_use]
    pub const fn new(requester: Requester) -> Self {
        Self { requester }
    }
}

impl nvpv::Session for RouteSession {
    fn dispatch(&mut self, family: u16, method: u16, body: &[u8]) -> HandlerResult {
        let forward = HostForward {
            requester: &self.requester,
            family,
        };
        route(family, method, body, &forward)
    }

    fn config_apply(&mut self, _family: u16, generation: u64, _body: &[u8]) {
        tracing::warn!(
            provider = "cp-005",
            generation,
            "CONFIG_APPLY ignored: CP-005's management family has no configuration"
        );
    }
}
