//! S2.7 task 3 slice 1: CP-023's handler for the tenant root's installation create (SEAM-17 route
//! `POST /v1/tenants/{tenant_id}/plugin-installations`, cluster authority, API-B29). The write is CP-019's: CP-023
//! forwards the inner `metadata.tenant_plugin_installations.create` through the agent (SEAM-16 host method 0x0101
//! `metadata.dispatch`); storage parses and checks the body, mints the grant and the `InstallationId`, and runs the
//! tenant-root check, the replay and the one transaction with its T2 audit event (`nv-stx-storage`
//! `scc_metadata::tenant_installation`).
//!
//! Order (each refusal forwards nothing, so nothing is committed):
//! 1. The target chain is exactly `[tenant]`, and the dispatch carries fields 3, 4, 9 and 14; anything else is malformed.
//! 2. The caller is a principal of that tenant; a system principal or another tenant's is the concealed not-found
//!    (SEAM-14 owner nv-stx7's ruling: tenant root only, decided by CP-019 in the transaction).
//! 3. No `If-Match` (`ERR_REVISION_CONFLICT`, 412).
//! 4. The inner request carries the same `request_id`, chain, deadline and fields 4, 9 and 14, and the body verbatim.
//!
//! CP-019's 201 is answered as it is when it carries the installation's ETag and this tenant's T2 audit reference
//! (INV-MGT-12, `check_tenant_route_audit`); a 201 without them, CP-019's ambiguous commit and an unanswered forward are
//! `ERR_OUTCOME_UNKNOWN` reconciled by the key fingerprint; any other answer passes through.
//!
//! S2.7 task 3 lend: [`change`] serves the tenant root's `POST …/plugin-installations/{installation_id}/enable` and
//! `/disable` the same way, over the chain `[tenant]` with the installation as path parameter `installation_id` (field
//! 6), forwarding `metadata.tenant_plugin_installations.enable` or `.disable`; their success is 200.

use nv_stx_errors::err;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::id::InstallationId;

use crate::security_profile::{
    Forwarded, MetadataForward, caller_of, outcome_unknown, refuse, unknown,
};

/// The inner operation CP-019 serves for CP-023.
pub const INNER_OPERATION: &str = "metadata.tenant_plugin_installations.create";

/// The route's operation (SEAM-17 registry row).
pub const OPERATION: &str = "tenants.plugin_installations.create";

/// The tenant a `[tenant]` chain names, or `None` for any other chain.
pub(crate) fn target_of(chain: &[dispatch::ScopeRef]) -> Option<[u8; 16]> {
    let [t] = chain else { return None };
    if t.kind != ScopeKind::Tenant as i32 {
        return None;
    }
    <[u8; 16]>::try_from(t.id.as_slice())
        .ok()
        .filter(|i| *i != [0; 16])
}

/// Handles one installation create (module docs). `request` is the route's dispatch as the agent sent it.
pub fn create(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        return DispatchResponse {
            status: 400,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
    };
    let (Some(tenant), Some((principal, fp))) =
        (target_of(&request.target_chain), caller_of(request))
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-62: only a principal of this tenant can be its root; anyone else sees nothing there
    let home = matches!(
        principal.home,
        nv_stx_types::principal::PrincipalHome::Tenant(t) if *t.as_bytes() == tenant
    );
    if !home {
        tracing::info!("cp-023: installation create refused: the caller is not of the tenant");
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    }
    if request.if_match.is_some() {
        return refuse(err::ERR_REVISION_CONFLICT, &id);
    }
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
        Forwarded::Answered(r) if r.status != 201 => {
            if outcome_unknown(&r) {
                tracing::warn!("cp-023: CP-019's installation commit outcome is unknown");
                return unknown(&id, &fp);
            }
            r
        }
        Forwarded::Answered(r) => {
            // SEAM-17 INV-MGT-12: the write's T2 event, in this tenant's administrative stream, committed with it
            if r.etag_revision.is_none() || dispatch::check_tenant_route_audit(&r, &tenant).is_err()
            {
                tracing::error!(
                    "cp-023: CP-019 answered 201 without this tenant's T2 audit reference"
                );
                return unknown(&id, &fp);
            }
            r
        }
        Forwarded::NotSent => {
            tracing::warn!("cp-023: installation create not forwarded; nothing committed");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
        Forwarded::Unknown => {
            tracing::warn!("cp-023: installation create forwarded with no answer; outcome unknown");
            unknown(&id, &fp)
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// S3.6 task 1 (WP-D2-06): the tenant root's installation reads. As for the create, the read and the decision are
// CP-019's (storage's `scc_metadata::tenant_installation::read_installations`): CP-023 pre-checks and forwards.
//
// Order (each refusal forwards nothing):
// 1. The target chain is exactly `[tenant]`, fields 3 and 4 agree on a cluster authority and field 14 is not 0; no body
//    and no `If-Match` (the agent sends none on a GET row): anything else is malformed.
// 2. The caller is a principal of that tenant; a system principal or another tenant's is the concealed not-found,
//    the very answer an unknown installation gets (SEAM-14 owner nv-stx7's condition 1): never a 200 with an empty list.
// 3. Any query is `MGT_FIELD_INVALID` (the routes take none). The get's one path parameter is `installation_id`; text
//    that is not a canonical `InstallationId` is the concealed not-found too (nv-stx6's tenancy condition).
// 4. The inner request carries the same `request_id`, chain, principal, deadline and field 14, and the get's ID in its
//    canonical text. CP-019's answer is passed through as it is; a forward that sent nothing or got no answer is
//    `ERR_DEPENDENCY_UNAVAILABLE` (a read wrote nothing: retry).
// ---------------------------------------------------------------------------------------------------------------------

/// `GET /v1/tenants/{tenant_id}/plugin-installations/{installation_id}` (SEAM-17 registry row).
pub const GET_OPERATION: &str = "tenants.plugin_installations.get";
/// `GET /v1/tenants/{tenant_id}/plugin-installations` (SEAM-17 registry row).
pub const LIST_OPERATION: &str = "tenants.plugin_installations.list";
/// The inner operations CP-019 serves for them (storage's allowlist rows for CP-023).
pub const INNER_GET: &str = "metadata.tenant_plugin_installations.get";
pub const INNER_LIST: &str = "metadata.tenant_plugin_installations.list";
/// The get's one path parameter.
pub const PARAM_INSTALLATION_ID: &str = "installation_id";

/// The read's caller (fields 3, 4 and 14), or `None` when they are absent or disagree (a host defect). (S4.19 task 1)
/// The tenant reads ([`crate::tenants`]) take theirs the same way.
pub(crate) fn reader_of(
    request: &DispatchRequest,
) -> Option<nv_stx_types::principal::PrincipalContext> {
    use nv_stx_types::principal::AuthorityScope;
    let authority = request.authority.as_ref()?.to_domain()?;
    let principal = request.principal.as_ref()?.to_domain()?;
    (matches!(authority, AuthorityScope::Cluster(_))
        && principal.authority == authority
        && request.principal_state_generation != 0)
        .then_some(principal)
}

/// Handles one installation get or list (the order above). `request` is the route's dispatch as the agent sent it.
pub fn read(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        return DispatchResponse {
            status: 400,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
    };
    let get = request.operation == GET_OPERATION;
    let (Some(tenant), Some(principal)) = (target_of(&request.target_chain), reader_of(request))
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    if request.if_match.is_some() || !request.body.is_empty() {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    }
    // SEAM-14 INV-AUZ-62: only a principal of this tenant can be its root; anyone else sees what an unknown ID sees
    let home = matches!(
        principal.home,
        nv_stx_types::principal::PrincipalHome::Tenant(t) if *t.as_bytes() == tenant
    );
    if !home {
        tracing::info!("cp-023: installation read refused: the caller is not of the tenant");
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    }
    // the routes take no query parameter: any query is refused, never ignored
    if !request.query.is_empty() {
        return refuse(nv_stx_errors::mgt::MGT_FIELD_INVALID, &id);
    }
    let path_params = match (get, request.path_params.as_slice()) {
        (false, []) => Vec::new(),
        (true, [p]) if p.name == PARAM_INSTALLATION_ID => {
            // an unparseable or non-canonical ID answers exactly as an unknown installation does, nothing sent
            let Some(install) = nv_stx_types::id::InstallationId::parse_text(&p.value)
                .ok()
                .filter(|i| i.to_text() == p.value)
            else {
                return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
            };
            vec![dispatch::PathParam {
                name: PARAM_INSTALLATION_ID.to_owned(),
                value: install.to_text(),
            }]
        }
        _ => return refuse(err::ERR_MALFORMED_MESSAGE, &id),
    };
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: if get { INNER_GET } else { INNER_LIST }.to_owned(),
        target_chain: request.target_chain.clone(),
        path_params,
        principal: request.principal.clone(),
        idempotency: request.idempotency.clone(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) => r,
        // a read wrote nothing whatever became of it: retry
        Forwarded::NotSent | Forwarded::Unknown => {
            tracing::warn!("cp-023: installation read not answered by CP-019");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
    }
}

/// (S2.7 task 3 lend) The enable route's operation (SEAM-17 registry row).
pub const ENABLE_OPERATION: &str = "tenants.plugin_installations.enable";
/// (S2.7 task 3 lend) The disable route's operation (SEAM-17 registry row).
pub const DISABLE_OPERATION: &str = "tenants.plugin_installations.disable";

/// (S2.7 task 3 lend) The change routes' path parameter, as the agent names it in field 6.
pub const INSTALLATION_ID: &str = "installation_id";

/// Which of the two change routes a dispatch is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verb {
    Enable,
    Disable,
}

impl Verb {
    /// The inner operation CP-019 serves for CP-023.
    #[must_use]
    pub fn inner_operation(self) -> &'static str {
        match self {
            Self::Enable => "metadata.tenant_plugin_installations.enable",
            Self::Disable => "metadata.tenant_plugin_installations.disable",
        }
    }
}

/// The installation a change request's field 6 names: exactly one entry, [`INSTALLATION_ID`], whose text parses to an
/// `InstallationId` and is that ID's canonical text; `None` otherwise (never trusted as the agent checked it).
fn installation_of(path_params: &[dispatch::PathParam]) -> Option<InstallationId> {
    let [p] = path_params else { return None };
    if p.name != INSTALLATION_ID {
        return None;
    }
    let id = InstallationId::parse_text(&p.value).ok()?;
    (id.to_text() == p.value).then_some(id)
}

/// (S2.7 task 3 lend) Handles one installation enable or disable, the way [`create`] handles a create: the chain is
/// `[tenant]` and field 6 names the installation (a malformed or missing one is the concealed not-found), the caller a
/// principal of that tenant (anyone else is the concealed not-found and nothing is forwarded), no `If-Match`; the inner
/// `metadata.tenant_plugin_installations.enable` or `.disable` carries fields 4, 9 and 14, the installation's canonical
/// field 6 and the body verbatim (storage refuses any body). CP-019's 200 is answered when it carries the
/// installation's ETag and this tenant's T2 audit reference; a 2xx without them, or of another status, is outcome
/// unknown; any other answer passes through.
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
    let (Some(tenant), Some((principal, fp))) =
        (target_of(&request.target_chain), caller_of(request))
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-15: the installation is looked up only under the chain's tenant; a malformed ID names none
    let Some(install) = installation_of(&request.path_params) else {
        tracing::info!(
            ?verb,
            "cp-023: installation change refused: field 6 names no well-formed installation"
        );
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    };
    // SEAM-14 INV-AUZ-62: only a principal of this tenant can be its root; anyone else sees nothing there
    let home = matches!(
        principal.home,
        nv_stx_types::principal::PrincipalHome::Tenant(t) if *t.as_bytes() == tenant
    );
    if !home {
        tracing::info!(
            ?verb,
            "cp-023: installation change refused: the caller is not of the tenant"
        );
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    }
    if request.if_match.is_some() {
        return refuse(err::ERR_REVISION_CONFLICT, &id);
    }
    // The SEAM-16 §3.19.5 inner hop, as for create
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: verb.inner_operation().to_owned(),
        target_chain: request.target_chain.clone(),
        path_params: vec![dispatch::PathParam {
            name: INSTALLATION_ID.to_owned(),
            value: install.to_text(),
        }],
        principal: request.principal.clone(),
        if_match: None,
        idempotency: request.idempotency.clone(),
        body: request.body.clone(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) if !(200..300).contains(&r.status) => {
            if outcome_unknown(&r) {
                tracing::warn!(
                    ?verb,
                    "cp-023: CP-019's installation change outcome is unknown"
                );
                return unknown(&id, &fp);
            }
            r
        }
        Forwarded::Answered(r) => {
            // SEAM-17 INV-MGT-12: the write's T2 event, in this tenant's administrative stream, committed with it, under
            // the route's own success status
            if r.status != 200
                || r.etag_revision.is_none()
                || dispatch::check_tenant_route_audit(&r, &tenant).is_err()
            {
                tracing::error!(
                    ?verb,
                    status = r.status,
                    "cp-023: CP-019 answered success without the installation's ETag or this tenant's T2 audit reference"
                );
                return unknown(&id, &fp);
            }
            r
        }
        Forwarded::NotSent => {
            tracing::warn!(
                ?verb,
                "cp-023: installation change not forwarded; nothing committed"
            );
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
        Forwarded::Unknown => {
            tracing::warn!(
                ?verb,
                "cp-023: installation change forwarded with no answer; outcome unknown"
            );
            unknown(&id, &fp)
        }
    }
}

#[cfg(test)]
#[path = "tenant_installation_read_tests.rs"]
mod read_tests;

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

    const TENANT: [u8; 16] = [0x61; 16];
    const OTHER: [u8; 16] = [0x62; 16];
    const CLUSTER: [u8; 16] = [0x0c; 16];
    const FP: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0x01, 0x02, 0x03, 0x04];
    const BODY: &str = r#"{"release_digest":"sha256:00","allowed_hooks":["put.admit"]}"#;

    fn cluster() -> dispatch::AuthorityScope {
        dispatch::AuthorityScope {
            kind: dispatch::AuthorityKind::Cluster as i32,
            id: CLUSTER.to_vec(),
        }
    }

    /// The caller; `None` is a system principal (empty home).
    fn request(home: Option<[u8; 16]>, tenant: [u8; 16]) -> DispatchRequest {
        DispatchRequest {
            request_id: vec![0x41; 16],
            operation: OPERATION.into(),
            target_chain: vec![dispatch::ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: tenant.to_vec(),
            }],
            body: BODY.as_bytes().to_vec(),
            deadline_unix_ms: 1_800_000_002_000,
            authority: Some(cluster()),
            principal: Some(dispatch::PrincipalContext {
                principal_id: vec![0x5a; 16],
                kind: dispatch::PrincipalKind::LocalUser as i32,
                home_tenant_id: home.map(|h| h.to_vec()).unwrap_or_default(),
                credential_id: vec![0x6c; 16],
                credential_generation: 3,
                authority: Some(cluster()),
            }),
            idempotency: Some(dispatch::IdempotencyBinding {
                key_fingerprint: FP.to_vec(),
                binding_digest: vec![0xd1; 32],
                actor_key_digest: vec![0xa7; 32],
            }),
            principal_state_generation: 7,
            ..DispatchRequest::default()
        }
    }

    /// A T2 `AuditRef` of `tenant`'s administrative stream at seq 1 (`t1`: a T1 namespace ref instead).
    fn audit_ref(tenant: [u8; 16], t1: bool) -> Vec<u8> {
        use nv_stx_telemetry::audit::proto::{
            AuditRef, AuditStreamRef, HeadPosition, OutboxPosition, ScopeKind as Tel, StreamKind,
            TelemetryScope, audit_ref::Position,
        };
        let (kind, scope, position) = if t1 {
            (
                StreamKind::T1,
                TelemetryScope {
                    kind: Tel::Namespace as i32,
                    tenant_id: tenant.to_vec(),
                    namespace_id: vec![0x81; 16],
                    ..Default::default()
                },
                Position::Outbox(OutboxPosition {
                    partition: 0,
                    commit_order: 1,
                }),
            )
        } else {
            (
                StreamKind::T2,
                TelemetryScope {
                    kind: Tel::Tenant as i32,
                    tenant_id: tenant.to_vec(),
                    ..Default::default()
                },
                Position::Head(HeadPosition { seq: 1 }),
            )
        };
        prost::Message::encode_to_vec(&AuditRef {
            stream: Some(AuditStreamRef {
                scope: Some(scope),
                stream_kind: kind as i32,
                partition: vec![0, 0],
            }),
            event_id: vec![0xae; 16],
            position: Some(position),
        })
    }

    struct Fwd {
        sent: RefCell<Vec<DispatchRequest>>,
        answer: DispatchResponse,
    }

    impl MetadataForward for Fwd {
        fn forward(&self, inner: &DispatchRequest) -> Forwarded {
            self.sent.borrow_mut().push(inner.clone());
            Forwarded::Answered(self.answer.clone())
        }
    }

    fn created(audit_ref: Vec<u8>) -> Fwd {
        Fwd {
            sent: RefCell::new(vec![]),
            answer: DispatchResponse {
                status: 201,
                body: br#"{"installation_id":"in_x","generation":"1"}"#.to_vec(),
                etag_revision: Some(1),
                audit_ref,
            },
        }
    }

    /// ALLOW (tenancy): a principal of the tenant is forwarded once, verbatim, and CP-019's 201 with this tenant's T2
    /// reference is answered as it is.
    #[test]
    fn s27_the_tenants_principal_is_forwarded_and_answered() {
        let fwd = created(audit_ref(TENANT, false));
        let r = create(&request(Some(TENANT), TENANT), &fwd);
        assert_eq!(r.status, 201);
        let sent = fwd.sent.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].operation, INNER_OPERATION);
        assert_eq!(sent[0].body, BODY.as_bytes());
        assert!(sent[0].authority.is_none() && sent[0].if_match.is_none());
    }

    /// DENY (tenancy): another tenant's principal and a system principal are the concealed not-found with nothing
    /// forwarded; an If-Match is 412; a 201 carrying another tenant's T2 reference, or a T1 one, is outcome unknown.
    #[test]
    fn s27_another_tenant_a_system_principal_or_a_foreign_audit_ref_is_refused() {
        for home in [Some(OTHER), None] {
            let fwd = created(audit_ref(TENANT, false));
            assert_eq!(create(&request(home, TENANT), &fwd).status, 404);
            assert!(fwd.sent.borrow().is_empty());
        }
        let fwd = created(audit_ref(TENANT, false));
        let mut r = request(Some(TENANT), TENANT);
        r.if_match = Some(1);
        assert_eq!(create(&r, &fwd).status, 412);
        assert!(fwd.sent.borrow().is_empty());
        for bad in [audit_ref(OTHER, false), audit_ref(TENANT, true)] {
            let a = create(&request(Some(TENANT), TENANT), &created(bad));
            assert_ne!(a.status, 201);
        }
    }

    /// The installation the change requests name, as text.
    fn in_text() -> String {
        InstallationId::from_bytes([0x42; 16]).unwrap().to_text()
    }

    fn param(name: &str, value: &str) -> dispatch::PathParam {
        dispatch::PathParam {
            name: name.into(),
            value: value.into(),
        }
    }

    /// A change route's dispatch: the `[tenant]` chain, the installation as field 6, the change's operation, no body.
    fn change_request(home: Option<[u8; 16]>, tenant: [u8; 16], verb: Verb) -> DispatchRequest {
        let mut r = request(home, tenant);
        r.path_params = vec![param(INSTALLATION_ID, &in_text())];
        r.operation = match verb {
            Verb::Enable => ENABLE_OPERATION,
            Verb::Disable => DISABLE_OPERATION,
        }
        .into();
        r.body = Vec::new();
        r
    }

    fn changed(audit_ref: Vec<u8>) -> Fwd {
        Fwd {
            sent: RefCell::new(vec![]),
            answer: DispatchResponse {
                status: 200,
                body: br#"{"installation_id":"in_x","generation":"2"}"#.to_vec(),
                etag_revision: Some(2),
                audit_ref,
            },
        }
    }

    /// S2.7 task 3 lend, ALLOW (tenancy): a principal of the tenant is forwarded once per change, with the inner
    /// operation, the `[tenant]` chain, the installation's canonical field 6, no body, no If-Match and no authority;
    /// CP-019's 200 with this tenant's T2 reference is answered as it is.
    #[test]
    fn s27ti_the_tenants_change_is_forwarded_and_answered() {
        for verb in [Verb::Enable, Verb::Disable] {
            let fwd = changed(audit_ref(TENANT, false));
            let req = change_request(Some(TENANT), TENANT, verb);
            let r = change(&req, &fwd, verb);
            assert_eq!((r.status, r.etag_revision), (200, Some(2)), "{verb:?}");
            let sent = fwd.sent.borrow();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].operation, verb.inner_operation());
            assert_eq!(sent[0].target_chain, req.target_chain);
            assert_eq!(sent[0].path_params, [param(INSTALLATION_ID, &in_text())]);
            assert!(sent[0].body.is_empty());
            assert!(sent[0].authority.is_none() && sent[0].if_match.is_none());
        }
    }

    /// S2.7 task 3 lend, DENY (tenancy): another tenant's principal and a system principal are the concealed 404 with
    /// nothing forwarded; an If-Match is 412; a field 6 that names no well-formed installation (missing, another name,
    /// another kind's ID, a non-canonical or unparseable text, two entries) is the concealed 404, forwarding nothing; a
    /// 200 carrying another tenant's T2 reference or a T1 one, and a 201 (not the route's success), are not answered as
    /// a success.
    #[test]
    fn s27ti_another_tenant_a_bad_id_or_a_foreign_answer_is_refused() {
        for verb in [Verb::Enable, Verb::Disable] {
            let fwd = changed(audit_ref(TENANT, false));
            for home in [Some(OTHER), None] {
                assert_eq!(
                    change(&change_request(home, TENANT, verb), &fwd, verb).status,
                    404
                );
            }
            let mut r = change_request(Some(TENANT), TENANT, verb);
            r.if_match = Some(1);
            assert_eq!(change(&r, &fwd, verb).status, 412);
            let upper = in_text().to_uppercase().replacen("IN_", "in_", 1);
            assert_ne!(upper, in_text());
            for params in [
                vec![],
                vec![param("plugin_binding_id", &in_text())],
                vec![param(INSTALLATION_ID, &in_text().replacen("in_", "bd_", 1))],
                vec![param(INSTALLATION_ID, "in_zzzzzzzzzzzzzzzzzzzzzzzzzz")],
                vec![param(INSTALLATION_ID, &upper)],
                vec![
                    param(INSTALLATION_ID, &in_text()),
                    param(INSTALLATION_ID, &in_text()),
                ],
            ] {
                let mut r = change_request(Some(TENANT), TENANT, verb);
                r.path_params = params;
                assert_eq!(change(&r, &fwd, verb).status, 404, "{:?}", r.path_params);
            }
            assert!(fwd.sent.borrow().is_empty(), "{verb:?}");
            for bad in [audit_ref(OTHER, false), audit_ref(TENANT, true)] {
                let a = change(
                    &change_request(Some(TENANT), TENANT, verb),
                    &changed(bad),
                    verb,
                );
                assert_ne!(a.status, 200, "{verb:?}");
            }
            let mut f = changed(audit_ref(TENANT, false));
            f.answer.status = 201;
            let a = change(&change_request(Some(TENANT), TENANT, verb), &f, verb);
            assert!(!(200..300).contains(&a.status), "{verb:?}");
        }
    }
}
