//! S4.21: the agent's side of `GET /v1/namespaces/{namespace_id}/observability/racks/snapshot`, the first
//! ProductDispatch(RackTelemetry) row (SEAM-17 §3.2; SEAM-18 §3.21, the racks routes at cluster authority).
//!
//! - **Authorization first.** The route asks storage's Authorization role `internal.auz.evaluate` (nv-stx7's SEAM-14
//!   ruling of 15 November 2026; [`super::cluster_session::evaluate`]) for the row's action on the target chain
//!   `[the principal's home tenant, the path's namespace]`, built from the verified session and the matched path only:
//!   no query or body byte reaches it. A system principal has no tenant to act in and is refused `AUZ_DENIED` before
//!   anything is asked (as [`super::cluster_dispatch`] does). `CONCEALED` is the concealed not-found, byte for byte
//!   the answer of an unknown namespace; `STALE` re-resolves the session once and asks once more.
//! - **Dispatch only on an explicit ALLOW.** Then, and only then, one `DISPATCH` goes to CP-020's management session
//!   (`provider-mgmt/cp-020/mgmt.sock`, `nv-stx.mgmt-handler.v1`): field 3 the cluster authority, field 4 the
//!   principal, field 14 the state generation storage's ALLOW answered for, the same target chain, no body, no
//!   idempotency binding (a read). CP-020 has no host methods: a nested request is a protocol violation.
//! - **Answer.** CP-020's 200 body is the snapshot as it is (a read: no `audit_ref`, no ETag). A dispatch that never
//!   left, or left and got no answer (nothing is changed by a read), is 503 `EXT_PROVIDER_UNAVAILABLE`.
//! - **The stream** (`.../racks/stream`, [`STREAM_OPERATION`]) takes the same authorization ([`RacksDispatch::authorize`],
//!   the snapshot's read action), once per connection, and then sends one dispatch per tick ([`super::racks_stream`]).

use std::sync::Arc;

use nv_stx_auth::cluster_session::VerifiedClusterSession;
use nv_stx_auth::realm::Audience;
use nv_stx_errors::{ErrorCode, auz, err, ext};
use nv_stx_extension_api::provider_channel::host::{NestedAnswer, NestedRequest};
use nv_stx_mgmt_api::dispatch::{
    self, DEADLINE_NO_WALL_CLOCK, DispatchRequest, ScopeKind, ScopeRef,
};
use nv_stx_mgmt_api::route::ActionSelector;
use nv_stx_types::action::ActionId;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{NamespaceId, RequestId};
use nv_stx_types::principal::{AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome};

use super::cluster_dispatch::{
    CLUSTER_SESSION_CREDENTIAL_GENERATION, Refused, RouteFailure, RouteHandler, RouteInput, Routed,
};
use super::cluster_session::StorageScc;
use super::cluster_session::evaluate::{self, PathTarget};

/// The snapshot route's operation (the registry row's, and CP-020's `RACKS_SNAPSHOT_OPERATION`).
pub(crate) const OPERATION: &str = "namespaces.observability.racks.read";

/// The stream route's operation (the registry row's, and CP-020's `RACKS_STREAM_OPERATION`;
/// [`super::racks_stream`]).
pub(crate) const STREAM_OPERATION: &str = "namespaces.observability.racks.stream";

/// The agent's side of the racks routes: CP-020's management session and storage's SCC, and the open streams.
pub(crate) struct RacksDispatch {
    handler: Arc<dyn RouteHandler>,
    storage: Arc<dyn StorageScc>,
    pub(crate) streams: super::racks_stream::RacksStreams,
}

impl RacksDispatch {
    pub(crate) fn new(handler: Arc<dyn RouteHandler>, storage: Arc<dyn StorageScc>) -> Self {
        Self {
            handler,
            storage,
            streams: super::racks_stream::RacksStreams::new(
                super::racks_stream::RacksTiming::PRODUCTION,
            ),
        }
    }

    /// The same, with the stream's clocks `timing` (tests).
    #[cfg(test)]
    pub(crate) fn with_timing(mut self, timing: super::racks_stream::RacksTiming) -> Self {
        self.streams = super::racks_stream::RacksStreams::new(timing);
        self
    }

    /// Runs `input` for the verified `session` as request `request` (module docs); `reresolve` verifies the session
    /// again after a `STALE` answer. Blocking.
    ///
    /// # Errors
    /// [`Refused`]: `ERR_CONCEALED_NOT_FOUND` (concealed, or a path namespace that does not parse), `AUZ_DENIED` (a
    /// system principal), the evaluate's own codes, `EXT_PROVIDER_UNAVAILABLE`.
    pub(crate) fn run(
        &self,
        session: &VerifiedClusterSession,
        reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
        input: &RouteInput<'_>,
        request: &RequestId,
    ) -> Result<Routed, Refused> {
        // SEAM-17 INV-MGT-34: the stream is answered by `racks_stream::open`, never as a one-shot read
        if input.row.operation.0 != OPERATION {
            return Err(Refused::Code(err::ERR_FEATURE_PLANNED));
        }
        let outer = self.authorize(session, reresolve, input, request)?;
        self.send(&outer)
    }

    /// The authorization half of [`Self::run`] for either racks row: the evaluate on [home tenant, path namespace],
    /// and on its explicit ALLOW the `DispatchRequest` to send (no body). Blocking.
    ///
    /// # Errors
    /// As [`Self::run`], less `EXT_PROVIDER_UNAVAILABLE` (nothing is sent).
    pub(crate) fn authorize(
        &self,
        session: &VerifiedClusterSession,
        reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
        input: &RouteInput<'_>,
        request: &RequestId,
    ) -> Result<DispatchRequest, Refused> {
        let row = input.row;
        // SEAM-17 INV-MGT-34: the snapshot and the stream are the racks rows served; another is planned (501)
        if row.operation.0 != OPERATION && row.operation.0 != STREAM_OPERATION {
            return Err(Refused::Code(err::ERR_FEATURE_PLANNED));
        }
        let Audience::ClusterMgmt(cluster) = session.audience else {
            return Err(Refused::Code(auz::AUZ_DENIED));
        };
        // the target chain: a system principal has no tenant to act in (never inferred from the target)
        let PrincipalHome::Tenant(tenant) = session.principal_home else {
            tracing::info!("racks route: a system principal on a namespace route; refused");
            return Err(Refused::Code(auz::AUZ_DENIED));
        };
        // SEAM-14 INV-AUZ-15: the namespace is the matched path's; nothing of the query or body is read
        let namespace = match input.params {
            [("namespace_id", ns)] => NamespaceId::parse_text(ns)
                .map_err(|_| Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?,
            _ => return Err(Refused::Code(err::ERR_FEATURE_PLANNED)),
        };
        let ActionSelector::Fixed(action) = row.action;
        let action: ActionId = action
            .0
            .parse()
            .map_err(|_| Refused::Code(err::ERR_INTERNAL))?;
        let target = PathTarget { tenant, namespace };
        // SEAM-14 INV-AUZ-22: only storage's explicit ALLOW, its echo checked, is permission (nv-stx's SEAM-17 ruling,
        // item 3); every other answer is refused here, before CP-020 is asked anything
        let permit =
            match evaluate::authorize(&*self.storage, request, session, reresolve, &action, target)
            {
                Ok(p) => p,
                Err(evaluate::Refused::Concealed) => {
                    return Err(Refused::Code(err::ERR_CONCEALED_NOT_FOUND));
                }
                Err(evaluate::Refused::Code(code)) => return Err(Refused::Code(code)),
            };
        tracing::debug!(
            policy_generation = permit.policy_generation(),
            "racks route: storage allowed; dispatching to CP-020"
        );
        let authority = AuthorityScope::Cluster(cluster);
        let generation = CredentialGeneration::new(CLUSTER_SESSION_CREDENTIAL_GENERATION)
            .ok_or(Refused::Code(err::ERR_INTERNAL))?;
        let principal = PrincipalContext {
            principal: session.principal_id,
            kind: session.principal_kind,
            home: session.principal_home,
            credential: CredentialRef {
                id: session.session_id,
                generation,
            },
            authority,
        };
        Ok(DispatchRequest {
            request_id: request.as_bytes().to_vec(),
            operation: row.operation.0.to_owned(),
            target_chain: vec![
                ScopeRef {
                    kind: ScopeKind::Tenant as i32,
                    id: tenant.as_bytes().to_vec(),
                },
                ScopeRef {
                    kind: ScopeKind::Namespace as i32,
                    id: namespace.as_bytes().to_vec(),
                },
            ],
            path_params: Vec::new(),
            authority: Some(dispatch::AuthorityScope::from_domain(&authority)),
            principal: Some(dispatch::PrincipalContext::from_domain(&principal)),
            if_match: None,
            idempotency: None,
            body: Vec::new(),
            // the agent has no wall clock (XO ruling TT-A1): CP-020's session deadline bounds it
            deadline_unix_ms: DEADLINE_NO_WALL_CLOCK,
            principal_state_generation: permit.principal_state_generation(),
            // field 13 (S4.18 B4 step 7) states a development epoch for CP-005's dev-only destinations; CP-020 reads none
            development_epoch: 0,
        })
    }

    /// Sends one authorized `outer` to CP-020's management session and maps its answer. Blocking.
    ///
    /// # Errors
    /// `EXT_PROVIDER_UNAVAILABLE` when no answer came; CP-020's refusal code.
    pub(crate) fn send(&self, outer: &DispatchRequest) -> Result<Routed, Refused> {
        // CP-020 has no host methods (SEAM-16 §3.19.5): a nested request is a protocol violation, nothing is relayed
        let mut no_relay = |_: &[u8; 32], _: NestedRequest<'_>| {
            tracing::warn!("racks route: CP-020 sent a nested request; session closed");
            NestedAnswer::Violation("CP-020 has no host methods")
        };
        match self.handler.dispatch(
            nv_stx_mgmt_api::discovery::ProviderRole::RackTelemetry,
            outer,
            &mut no_relay,
        ) {
            Ok(r) if r.status == 200 => Ok(Routed::Ok(200, r.body, None)),
            Ok(r) => Ok(Routed::Problem(
                u16::try_from(r.status).unwrap_or(500),
                r.body,
            )),
            // a read changes nothing: an answer that never came is the provider being unavailable
            Err(RouteFailure::NotSent | RouteFailure::Unknown) => {
                Err(Refused::Code(ext::EXT_PROVIDER_UNAVAILABLE))
            }
            Err(RouteFailure::Refused(code)) => {
                tracing::warn!(code = ?code.name(), "racks route: CP-020 refused the routed dispatch");
                Err(Refused::Code(code))
            }
        }
    }
}
