//! S4.21: the agent's side of `GET /v1/namespaces/{namespace_id}/observability/racks/snapshot`, the first
//! ProductDispatch(RackTelemetry) row (SEAM-17 §3.2; SEAM-18 §3.21, the racks routes at cluster authority).
//!
//! - **Authorization first.** The route asks storage's Authorization role `internal.auz.evaluate` (nv-stx7's SEAM-14
//!   ruling of 15 November 2026; [`super::cluster_session::evaluate`]) for the row's action on the target chain
//!   `[the principal's home tenant, the path's namespace]`, built from the verified session and the matched path only:
//!   no query or body byte reaches it. A system principal has no tenant to act in and is refused `AUZ_DENIED` before
//!   anything is asked (as [`super::cluster_dispatch`] does). `CONCEALED` is the concealed not-found, byte for byte
//!   the answer of an unknown namespace; `STALE` re-resolves the session once and asks once more. This check is
//!   [`authorize_namespace`], which the namespace metrics route ([`super::ns_metrics_route`], S4.22) takes as well.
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
use nv_stx_mgmt_api::route::{ActionSelector, RouteSpec};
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

/// S4.21 tasks 3-4: `POST /v1/namespaces/{namespace_id}/observability/racks/sessions` (CP-020's
/// `fast::SESSIONS_OPERATION`). Authorized exactly as the snapshot (the row takes the snapshot's action); then the
/// body is checked, the agent's per-start issuer key goes to CP-020 in the dispatch, and the agent signs a ticket for
/// the endpoint CP-020 answers with ([`super::racks_ticket`]).
pub(crate) const SESSIONS_OPERATION: &str = "namespaces.observability.racks.sessions.create";

/// The sessions row's body bound (the registry's `max_bytes`).
const SESSIONS_BODY_MAX: usize = 1_024;

/// The agent's side of the racks routes: CP-020's management session and storage's SCC, the open streams and the
/// ticket issuer key.
pub(crate) struct RacksDispatch {
    handler: Arc<dyn RouteHandler>,
    storage: Arc<dyn StorageScc>,
    pub(crate) streams: super::racks_stream::RacksStreams,
    /// The per-start ticket issuer key (XO ruling 1), in memory only; `None` if the CSPRNG failed at start.
    ticket_key: Option<super::racks_ticket::TicketKey>,
}

impl RacksDispatch {
    /// Draws this agent start's ticket issuer key.
    pub(crate) fn new(handler: Arc<dyn RouteHandler>, storage: Arc<dyn StorageScc>) -> Self {
        let ticket_key = super::racks_ticket::TicketKey::generate();
        if ticket_key.is_none() {
            tracing::error!(
                "racks route: the ticket issuer key could not be drawn; fast sessions answer 503"
            );
        }
        Self {
            handler,
            storage,
            streams: super::racks_stream::RacksStreams::new(
                super::racks_stream::RacksTiming::PRODUCTION,
            ),
            ticket_key,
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
        let op = input.row.operation.0;
        if op != OPERATION && op != SESSIONS_OPERATION {
            return Err(Refused::Code(err::ERR_FEATURE_PLANNED));
        }
        let (mut outer, tenant, namespace) =
            self.authorize_scope(session, reresolve, input, request)?;
        if op != SESSIONS_OPERATION {
            return self.send(&outer, input.row.path_template);
        }
        // S4.21: the sessions row's body, checked only after the ALLOW; the snapshot reads none
        let req = parse_sessions_body(input.body)?;
        let Some(key) = &self.ticket_key else {
            return Err(Refused::Code(ext::EXT_PROVIDER_UNAVAILABLE));
        };
        outer.body = serde_json::json!({"issuer_key": super::racks_ticket::hex(&key.public())})
            .to_string()
            .into_bytes();
        match self.send(&outer, input.row.path_template)? {
            Routed::Ok(_, body, _) => {
                let grant = Ticketing {
                    principal: session.principal_id,
                    tenant,
                    namespace,
                };
                grant
                    .issue(key, &req, &body)
                    .map(|b| Routed::Ok(200, b, None))
            }
            other => Ok(other),
        }
    }

    /// The authorization half of [`Self::run`] for every racks row: the evaluate on [home tenant, path namespace],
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
        self.authorize_scope(session, reresolve, input, request)
            .map(|(outer, _, _)| outer)
    }

    /// [`Self::authorize`], also returning the authorized [tenant, namespace] (the sessions row signs its ticket for
    /// them).
    fn authorize_scope(
        &self,
        session: &VerifiedClusterSession,
        reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
        input: &RouteInput<'_>,
        request: &RequestId,
    ) -> Result<(DispatchRequest, nv_stx_types::id::TenantId, NamespaceId), Refused> {
        let row = input.row;
        // SEAM-17 INV-MGT-34: the snapshot, the stream and the fast-session ticket are the racks rows served; another
        // is planned (501), never a no-op
        if row.operation.0 != OPERATION
            && row.operation.0 != STREAM_OPERATION
            && row.operation.0 != SESSIONS_OPERATION
        {
            return Err(refused_early(
                row,
                "operation_not_served",
                err::ERR_FEATURE_PLANNED,
            ));
        }
        let NamespaceGrant {
            cluster,
            tenant,
            namespace,
            permit,
        } = authorize_namespace(&*self.storage, session, reresolve, input, request)?;
        let ActionSelector::Fixed(action) = row.action;
        tracing::info!(
            f.route = row.path_template,
            f.action = action.0,
            f.decision = "allow",
            f.policy_generation = permit.policy_generation(),
            f.caller_kind = ?session.principal_kind,
            f.home_tenant = %tenant.to_text(),
            f.namespace_id = %namespace.to_text(),
            "racks route: evaluate decided; dispatching to CP-020"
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
        let outer = DispatchRequest {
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
            query: Vec::new(),
            // field 13 (S4.18 B4 step 7) states a development epoch for CP-005's dev-only destinations; CP-020 reads none
            development_epoch: 0,
            kms_admin: None,
            lent_ids: Vec::new(),
        };
        Ok((outer, tenant, namespace))
    }

    /// Sends one authorized `outer` to CP-020's management session and maps its answer. Blocking.
    ///
    /// # Errors
    /// `EXT_PROVIDER_UNAVAILABLE` when no answer came; CP-020's refusal code.
    pub(crate) fn send(&self, outer: &DispatchRequest, route: &str) -> Result<Routed, Refused> {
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
            Ok(r) if r.status == 200 => {
                tracing::info!(
                    f.route = route,
                    f.status = r.status,
                    f.body_len = r.body.len(),
                    "racks route: CP-020 answered"
                );
                Ok(Routed::Ok(200, r.body, None))
            }
            Ok(r) => {
                // S1.18 rerun 7 triage: CP-020's own non-200 (a 404 here is CP-020's not-found, after an ALLOW, never
                // a concealed deny), with the problem codes its body names
                let (code, detail_code) = problem_codes(&r.body);
                tracing::warn!(
                    f.route = route,
                    f.status = r.status,
                    f.problem_code = code.as_str(),
                    f.detail_code = detail_code.as_str(),
                    f.body_len = r.body.len(),
                    "racks route: CP-020 answered non-200 (after an ALLOW; not a concealed deny)"
                );
                Ok(Routed::Problem(
                    u16::try_from(r.status).unwrap_or(500),
                    r.body,
                ))
            }
            // a read changes nothing: an answer that never came is the provider being unavailable
            Err(failure @ (RouteFailure::NotSent | RouteFailure::Unknown)) => {
                tracing::warn!(
                    f.route = route,
                    f.failure = if matches!(failure, RouteFailure::NotSent) {
                        "not_sent (no CP-020 management session, or the send failed)"
                    } else {
                        "unknown (sent, no answer)"
                    },
                    f.status = 503,
                    "racks route: CP-020 dispatch failed; 503 EXT_PROVIDER_UNAVAILABLE"
                );
                Err(Refused::Code(ext::EXT_PROVIDER_UNAVAILABLE))
            }
            Err(RouteFailure::Refused(code)) => {
                tracing::warn!(code = ?code.name(), "racks route: CP-020 refused the routed dispatch");
                Err(Refused::Code(code))
            }
        }
    }
}

/// What [`authorize_namespace`] allowed: the session's cluster, the target chain [home tenant, path namespace] and
/// storage's permit for it.
pub(crate) struct NamespaceGrant {
    pub(crate) cluster: nv_stx_types::id::ClusterId,
    pub(crate) tenant: nv_stx_types::id::TenantId,
    pub(crate) namespace: NamespaceId,
    pub(crate) permit: evaluate::Permit,
}

/// One named refusal before the evaluate (S1.18 rerun 7 triage: the agent's sink is fixed at INFO, so a debug line
/// never shows); no token, principal ID or object key, only the reason and the route template.
fn refused_early(row: &RouteSpec, reason: &'static str, code: ErrorCode) -> Refused {
    tracing::warn!(
        f.route = row.path_template,
        f.reason = reason,
        f.code = code.name().unwrap_or("unregistered"),
        "namespace route: refused before the evaluate"
    );
    Refused::Code(code)
}

/// The namespace membership check of every cluster-authority row on `/v1/namespaces/{namespace_id}/observability/…`
/// (module docs "Authorization first"): the racks rows ([`RacksDispatch::authorize`]) and the namespace metrics row
/// ([`super::ns_metrics_route`]) take this one function, so a caller is refused by each exactly alike. Storage's
/// `internal.auz.evaluate` (over `storage`) is asked for the row's fixed action on [the principal's home tenant, the
/// matched path's namespace], from the verified session and the path only; only its explicit ALLOW is a grant.
/// Blocking.
///
/// # Errors
/// [`Refused::Code`]: `AUZ_DENIED` (not a cluster session; a system principal), `ERR_CONCEALED_NOT_FOUND` (a path
/// namespace that does not parse; storage's `CONCEALED`, byte for byte an unknown namespace), `ERR_FEATURE_PLANNED`
/// (unexpected path parameters), `ERR_INTERNAL` (an action that does not parse), the evaluate's own codes.
pub(crate) fn authorize_namespace(
    storage: &dyn StorageScc,
    session: &VerifiedClusterSession,
    reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
    input: &RouteInput<'_>,
    request: &RequestId,
) -> Result<NamespaceGrant, Refused> {
    let row = input.row;
    let early = |reason: &'static str, code: ErrorCode| refused_early(row, reason, code);
    let Audience::ClusterMgmt(cluster) = session.audience else {
        return Err(early("audience_not_cluster", auz::AUZ_DENIED));
    };
    // the target chain: a system principal has no tenant to act in (never inferred from the target)
    let PrincipalHome::Tenant(tenant) = session.principal_home else {
        tracing::info!("namespace route: a system principal on a namespace route; refused");
        return Err(early("system_principal", auz::AUZ_DENIED));
    };
    // SEAM-14 INV-AUZ-15: the namespace is the matched path's; nothing of the query or body is read
    let namespace = match input.params {
        [("namespace_id", ns)] => NamespaceId::parse_text(ns).map_err(|_| {
            early(
                "namespace_id_unparsable (concealed 404)",
                err::ERR_CONCEALED_NOT_FOUND,
            )
        })?,
        _ => return Err(early("path_params_unexpected", err::ERR_FEATURE_PLANNED)),
    };
    let ActionSelector::Fixed(action) = row.action;
    let action: ActionId = action
        .0
        .parse()
        .map_err(|_| early("action_unparsable", err::ERR_INTERNAL))?;
    let target = PathTarget { tenant, namespace };
    // S1.18 rerun 7 triage: the evaluate's decision, its inputs (the principal's kind, never its ID) and the answer it
    // leads to; a concealed 404 here is a deny (or an unknown namespace) concealed, never a missing route
    let decided = |decision: &'static str, code: Option<ErrorCode>, status: u16| {
        tracing::warn!(
            f.route = row.path_template,
            f.action = action.as_str(),
            f.decision = decision,
            f.code = code.and_then(ErrorCode::name).unwrap_or(""),
            f.status = status,
            f.caller_kind = ?session.principal_kind,
            f.home_tenant = %tenant.to_text(),
            f.namespace_id = %namespace.to_text(),
            "namespace route: evaluate decided"
        );
    };
    // SEAM-14 INV-AUZ-22: only storage's explicit ALLOW, its echo checked, is permission (nv-stx's SEAM-17 ruling, item
    // 3); every other answer is refused here, before anything of the namespace is read or asked
    match evaluate::authorize(storage, request, session, reresolve, &action, target) {
        Ok(permit) => Ok(NamespaceGrant {
            cluster,
            tenant,
            namespace,
            permit,
        }),
        Err(evaluate::Refused::Concealed) => {
            decided(
                "concealed (deny or unknown namespace; rendered as the concealed 404)",
                Some(err::ERR_CONCEALED_NOT_FOUND),
                404,
            );
            Err(Refused::Code(err::ERR_CONCEALED_NOT_FOUND))
        }
        Err(evaluate::Refused::Code(code)) => {
            decided("refused", Some(code), 0);
            Err(Refused::Code(code))
        }
    }
}

/// The sessions row's checked body (`RacksSessionCreate`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SessionsRequest {
    /// The publisher the client asks for, 32 lowercase hex, if it named one.
    pub(crate) publisher_id: Option<String>,
}

/// `{"client_kind": "native", "publisher_id"?: <32 hex>, "shards"?: []}` and nothing else, within the row's bound.
///
/// # Errors
/// `ERR_LIMIT_EXCEEDED` over the bound; `MGT_FIELD_INVALID` for a body that is not that object (an unknown member, a
/// wrong type, an unknown `client_kind`, a malformed `publisher_id`, more than 16 shards); `ERR_FEATURE_PLANNED` for
/// `client_kind` `browser` (XO ruling 3: until an origin allowlist exists) and for a non-empty `shards` (no
/// assignment authority yet).
pub(crate) fn parse_sessions_body(body: &[u8]) -> Result<SessionsRequest, Refused> {
    use nv_stx_errors::mgt;
    use serde_json::Value;
    let invalid = || Refused::Code(mgt::MGT_FIELD_INVALID);
    if body.len() > SESSIONS_BODY_MAX {
        return Err(Refused::Code(err::ERR_LIMIT_EXCEEDED));
    }
    let v: Value = serde_json::from_slice(body).map_err(|_| invalid())?;
    let o = v.as_object().ok_or_else(invalid)?;
    if o.keys()
        .any(|k| !["client_kind", "publisher_id", "shards"].contains(&k.as_str()))
    {
        return Err(invalid());
    }
    match o.get("client_kind").and_then(Value::as_str) {
        Some("native") => {}
        Some("browser") => return Err(Refused::Code(err::ERR_FEATURE_PLANNED)),
        _ => return Err(invalid()),
    }
    match o.get("shards") {
        None => {}
        Some(Value::Array(a)) if a.len() > 16 || a.iter().any(|s| !s.is_string()) => {
            return Err(invalid());
        }
        Some(Value::Array(a)) if a.is_empty() => {}
        Some(Value::Array(_)) => return Err(Refused::Code(err::ERR_FEATURE_PLANNED)),
        Some(_) => return Err(invalid()),
    }
    let publisher_id = match o.get("publisher_id") {
        None => None,
        Some(Value::String(p))
            if p.len() == 32 && p.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            Some(p.clone())
        }
        Some(_) => return Err(invalid()),
    };
    Ok(SessionsRequest { publisher_id })
}

/// The authorized scope a ticket is issued for.
struct Ticketing {
    principal: nv_stx_types::id::PrincipalId,
    tenant: nv_stx_types::id::TenantId,
    namespace: NamespaceId,
}

impl Ticketing {
    /// The ticket answer from CP-020's endpoint description `cp020` (its `fast::FastHub::describe`), signed by `key`.
    fn issue(
        &self,
        key: &super::racks_ticket::TicketKey,
        req: &SessionsRequest,
        cp020: &[u8],
    ) -> Result<Vec<u8>, Refused> {
        use serde_json::Value;
        // an answer the agent cannot read is the provider failing, never a ticket for a guessed endpoint
        let unavailable = || {
            tracing::warn!("racks sessions: CP-020's endpoint answer does not parse");
            Refused::Code(ext::EXT_PROVIDER_UNAVAILABLE)
        };
        let d: Value = serde_json::from_slice(cp020).map_err(|_| unavailable())?;
        let text = |k: &str| d.get(k).and_then(Value::as_str).ok_or_else(unavailable);
        let hex_of = |k: &str, n: usize| {
            let s = text(k)?;
            (s.len() == n && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
                .then_some(s)
                .ok_or_else(unavailable)
        };
        let (publisher_id, boot, digest) = (
            hex_of("publisher_id", 32)?,
            hex_of("publisher_boot", 16)?,
            hex_of("endpoint_digest", 64)?,
        );
        let url = text("url")?;
        let now: u64 = text("now_ns")?.parse().map_err(|_| unavailable())?;
        let fast_source = match text("fast_source")? {
            s @ ("live" | "none") => s,
            _ => return Err(unavailable()),
        };
        // the client named another publisher than this card's: that field is wrong, nothing is issued
        if req
            .publisher_id
            .as_deref()
            .is_some_and(|p| p != publisher_id)
        {
            return Err(Refused::Code(nv_stx_errors::mgt::MGT_FIELD_INVALID));
        }
        let mut ticket_id = [0u8; 16];
        aws_lc_rs::rand::fill(&mut ticket_id).map_err(|_| Refused::Code(err::ERR_INTERNAL))?;
        let grant = super::racks_ticket::Grant {
            ticket_id,
            principal: self.principal,
            tenant: self.tenant,
            namespace: self.namespace,
            publisher_id,
            publisher_boot: boot,
            endpoint_digest: digest,
            not_before: now,
        };
        let ticket = key.sign(&grant.payload(key));
        tracing::info!(
            namespace = %self.namespace.to_text(),
            key_id = %super::racks_ticket::hex(&key.id()),
            "racks sessions: fast-session ticket issued"
        );
        serde_json::to_vec(&serde_json::json!({
            "ticket": ticket,
            "expires": grant.expires().to_string(),
            "not_before": now.to_string(),
            "lifetime_s": super::racks_ticket::LIFETIME_NS / 1_000_000_000,
            "url": url,
            "endpoint_digest": digest,
            "publisher_id": publisher_id,
            "fast_source": fast_source,
        }))
        .map_err(|_| Refused::Code(err::ERR_INTERNAL))
    }
}

/// The `code` and `detail_code` members of a problem body, for the diagnostic line only: each kept when it is a short
/// code name (ASCII letters, digits and `_`, at most 64 bytes), else `""`; a body that is not a JSON object gives
/// `("", "")`. Nothing else of the body is read.
fn problem_codes(body: &[u8]) -> (String, String) {
    let Ok(serde_json::Value::Object(o)) = serde_json::from_slice::<serde_json::Value>(body) else {
        return (String::new(), String::new());
    };
    let pick = |name: &str| {
        o.get(name)
            .and_then(serde_json::Value::as_str)
            .filter(|s| s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
            .map(str::to_owned)
            .unwrap_or_default()
    };
    (pick("code"), pick("detail_code"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(r: Result<SessionsRequest, Refused>) -> Option<ErrorCode> {
        match r {
            Err(Refused::Code(c)) => Some(c),
            _ => None,
        }
    }

    /// DENY: browsers and shards are planned, malformed bodies are field errors, an oversize body is over the limit.
    /// ALLOW: native with or without a publisher and an empty shard list.
    #[test]
    fn the_sessions_body_admits_native_only() {
        assert_eq!(
            parse_sessions_body(br#"{"client_kind":"native"}"#),
            Ok(SessionsRequest { publisher_id: None })
        );
        let p = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            parse_sessions_body(
                format!(r#"{{"client_kind":"native","publisher_id":"{p}","shards":[]}}"#)
                    .as_bytes()
            ),
            Ok(SessionsRequest {
                publisher_id: Some(p.to_owned())
            })
        );
        assert_eq!(
            code(parse_sessions_body(br#"{"client_kind":"browser"}"#)),
            Some(err::ERR_FEATURE_PLANNED)
        );
        assert_eq!(
            code(parse_sessions_body(
                br#"{"client_kind":"native","shards":["hd_01h00000000000000000000051"]}"#
            )),
            Some(err::ERR_FEATURE_PLANNED)
        );
        for bad in [
            &b"{}"[..],
            b"[]",
            b"not json",
            br#"{"client_kind":"tablet"}"#,
            br#"{"client_kind":"native","x":1}"#,
            br#"{"client_kind":"native","publisher_id":"ABC"}"#,
            br#"{"client_kind":"native","shards":{}}"#,
            br#"{"client_kind":"native","shards":[1]}"#,
        ] {
            assert_eq!(
                code(parse_sessions_body(bad)),
                Some(nv_stx_errors::mgt::MGT_FIELD_INVALID),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        let big = format!(
            r#"{{"client_kind":"native","pad":"{}"}}"#,
            "x".repeat(1_100)
        );
        assert_eq!(
            code(parse_sessions_body(big.as_bytes())),
            Some(err::ERR_LIMIT_EXCEEDED)
        );
    }

    #[test]
    fn problem_codes_keeps_only_short_code_names() {
        let body = br#"{"code":"not_found","detail_code":"TEL_X_1","detail":"free text"}"#;
        assert_eq!(
            problem_codes(body),
            ("not_found".to_owned(), "TEL_X_1".to_owned())
        );
        // free text, an over-long value, a non-string or a body that is not an object is never logged
        let odd = br#"{"code":"has space","detail_code":7}"#;
        assert_eq!(problem_codes(odd), (String::new(), String::new()));
        let long = format!(r#"{{"code":"{}"}}"#, "a".repeat(65));
        assert_eq!(problem_codes(long.as_bytes()).0, "");
        assert_eq!(problem_codes(b"[1]"), (String::new(), String::new()));
        assert_eq!(problem_codes(b""), (String::new(), String::new()));
    }
}
