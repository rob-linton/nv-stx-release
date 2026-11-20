//! S5.8 slice 1 part H (WP-D4-08 task 1): the agent's `[System(cluster)]` chain for the cluster's system rows,
//! `system.ingress_groups.get` and `system.ingress_groups.frontend_config` (nv-stx3's SEAM-17 rulings of 15 and 16
//! November 2026; nv-stx7's SEAM-14 part I ruling; CP-023's handler is `nv_stx_cp_023_admin::ingress_groups`).
//!
//! - **Who.** A session of another audience than `ClusterMgmt` is misdirected, 421 `MGT_AUTHORITY_MISMATCH`, the
//!   established answer for a route of the other authority (SEAM-17 INV-MGT-03). Only a system principal is served: a
//!   tenant-home principal is `AUZ_DENIED` with nothing sent. The tenant and namespace rows keep their own
//!   system-principal deny ([`super::outer_request`]).
//! - **Target.** The chain is exactly `[System(cluster)]` (`ScopeKind::System`), the cluster of the session's
//!   `Audience::ClusterMgmt`, never a path or body value.
//! - **Params.** Field 6 is exactly `ingress_group_id`, whose text must parse as an `ig_` ID and round-trip to the very
//!   text sent: anything else is the concealed not-found with nothing sent. A row matched with any other path
//!   parameter is 501 `ERR_FEATURE_PLANNED`. Field 7 is the row's query, checked against the row's query schema (the
//!   registry's `openapi.query`: `frontend_config` takes exactly `frontend`, a SEAM-12 `Token`; `get` takes none), then
//!   [`dispatch::check_params`]: a violation is `MGT_FIELD_INVALID` naming [`ParamsField::path`], never the value, with
//!   nothing sent.
//! - **Authorization.** Storage's `internal.auz.evaluate` for `mgmt:system.ingress_groups.read` on the System target
//!   ([`evaluate::authorize_system`]); its request carries no path parameter and no query. Only an explicit `ALLOW`
//!   whose echo matched dispatches. `CONCEALED` is rendered exactly as the tenant-principal deny, the same
//!   `AUZ_DENIED` 403 problem byte for byte (nv-stx7's addition (b)): the log row keeps the real cause, never the
//!   client. `STALE` re-resolves the session once and asks once more; a second comes after the re-resolve validated the
//!   token again, so it is a generation race, not a token fault: 409 `AUZ_POLICY_CHANGED`, and the token stays usable
//!   (nv-stx7's SEAM-14 owner ruling of 18 November 2026, as #2923's tenant row); `UNAVAILABLE` is its 503.
//! - **(S4.2-B) The tenant limits change.** `tenants.limits.update` ([`is_system_tenant_row`]) is a tenant row a
//!   system principal acts on: the outer `DISPATCH` is the tenant row's ([`super::outer_request_acting`]: `If-Match`,
//!   key, body bound, the chain `[the path's tenant]`, field 9 bound to the system actor), then storage's evaluate for
//!   `mgmt:tenants.limits.update` on the System target, refused and re-resolved as here, except that a second `STALE`
//!   is 409 `AUZ_POLICY_CHANGED` (nv-stx7's ruling F), never the 401; field 14 is the generation the `ALLOW` answered
//!   for. The decision is a pre-check: CP-019 decides again on the System rows it locks in the write's
//!   own transaction.
//! - **(S3.6 slice 2) The tenant user create.** `tenants.users.create` (`POST T/users`, [`is_system_tenant_row`]) takes
//!   the same path: the tenant row's outer `DISPATCH` (the key required, the body bound, the chain `[the path's tenant]`,
//!   field 9 bound to the system actor), then storage's evaluate for `mgmt:tenants.users.create` on the System target
//!   (the super administrator's alone today; the tenant administrator grant is deferred, SEAM-14 line 3043), a second
//!   `STALE` 409 `AUZ_POLICY_CHANGED`; a tenant-home principal, its tenant's root included, is `AUZ_DENIED` with
//!   nothing sent. Storage decides again before it mints anything. The 201 holds the user's secret: the agent relays
//!   it once and never logs a body.
//! - **(S3.6 slice 3) The tenant user's added S3 key.** `tenants.users.s3_credentials.create` (`POST
//!   T/users/{user_id}/s3-credentials`, [`is_system_tenant_row`]) takes the same path for
//!   `mgmt:tenants.users.s3_credentials.create`; its `{user_id}` (a `PrincipalId` text, else `AUZ_DENIED` with nothing
//!   sent) rides to CP-023 as path parameter [`PARAM_USER_ID`] in its canonical text, never in the target chain (it is
//!   no scope). Storage decides before the user is looked up, so an unauthorized caller only ever gets the deny.
//! - **(S3.6 slice 4) The tenant user's S3 key revoke.** `tenants.users.s3_credentials.revoke` (`POST
//!   T/users/{user_id}/s3-credentials/{credential_id}/revoke`, [`is_system_tenant_row`]) takes the same path for
//!   `mgmt:tenants.users.s3_credentials.revoke`; its `{credential_id}` (a `CredentialId` text, else `AUZ_DENIED` with
//!   nothing sent) rides after the user as path parameter [`PARAM_CREDENTIAL_ID`], never in the chain. Storage decides
//!   before the credential is looked up, so an unauthorized caller gets the deny whether or not it exists.
//! - **(S4.2-C) The System super-admin grant.** `system.role_bindings.create` ([`is_system_grant_row`],
//!   `POST /v1/system/role-bindings`) is a System row a system principal writes: the outer `DISPATCH` is built by
//!   [`super::outer_request_acting`] (`Acting::SystemGrant`): the key and body bound, the chain `[System(cluster)]` of
//!   the session's audience, field 9 bound to the system actor, field 14 the session's generation; a tenant-home
//!   principal is `AUZ_DENIED` with nothing sent. Storage is NOT asked first: the root's single-use first grant holds no
//!   binding of the action, so an evaluate would conceal it; CP-019 decides the grant (a super administrator's, or the
//!   root's first) on the System rows and the first-grant marker it locks in the write's own transaction (nv-stx7's
//!   SEAM-14 owner ruling of 18 November 2026).
//! - **Dispatch.** Then one `DISPATCH` to CP-023, a read: field 3 the cluster authority, field 4 the principal, field 14
//!   the state generation the `ALLOW` answered for, no idempotency binding, no `If-Match`, no body. CP-023's nested
//!   `metadata.dispatch` is relayed under the same inner-hop check as every cluster row.
//! - **(S5.8 slice 2) The write.** `system.ingress_groups.update` (`PUT S/ingress-groups/{ingress_group_id}`,
//!   [`is_system_write_row`]) takes the checks above (no query), then the row's own refusals before storage is asked
//!   ([`super::outer_request_acting`] with `Acting::SystemRow`): a body over 16384 bytes is 413; no `If-Match` is 428
//!   `ERR_PRECONDITION_REQUIRED` with nothing sent, `"0"` or `"r0"` is create-only (field 5 `0`), `"r<n>"` replaces at
//!   record revision `n`, any other tag 412; no `Idempotency-Key` is 400 `ERR_IDEMPOTENCY_KEY_REQUIRED`; field 9 binds the
//!   system actor, the exact `If-Match` and the body. Then storage's evaluate for `mgmt:system.ingress_groups.write`
//!   (nv-stx7's ruling (a): `system.infrastructure-admin` only), refused and re-resolved as above, except that a
//!   second `STALE` is 409 `AUZ_POLICY_CHANGED` (a mutation, as the tenant limits change). The decision is the edge
//!   gate: storage evaluates again and seals its allow on the granting binding, and CP-019 locks that binding and the
//!   principal in the write's own transaction. Field 14 is the generation the `ALLOW` answered for.
//! - **(SEAM-06 §3.15.5) The time policy.** `system.time_policy.get` (`GET S/time-policy`) and
//!   `system.time_policy.update` (`PATCH S/time-policy`) are System rows with no path parameter (any is 501, as above)
//!   and no query. The read is decided as the ingress-group read, for `mgmt:system.time_policy.read`; the change as
//!   the ingress-group write (body bound, `If-Match` required: none is 428, `"0"`/`"r0"` expects no policy, `"r<n>"`
//!   generation `n`; `Idempotency-Key` required), for `mgmt:system.time_policy.update`, which only `system.super-admin`
//!   holds (nv-stx7's ruling: time policy is trust, not infrastructure). Storage evaluates the change again, enforces
//!   the NTS-only, two-operator bar (422) and CP-019 compares the generation (412) in the change's own transaction.

use nv_stx_auth::catalogue::{
    ACTION_SYSTEM_INGRESS_GROUPS_READ, ACTION_SYSTEM_INGRESS_GROUPS_WRITE,
    ACTION_SYSTEM_TIME_POLICY_READ, ACTION_SYSTEM_TIME_POLICY_UPDATE, ACTION_TENANT_LIMITS_UPDATE,
    ACTION_TENANTS_USERS_CREATE, ACTION_TENANTS_USERS_S3_CREDENTIALS_CREATE,
    ACTION_TENANTS_USERS_S3_CREDENTIALS_REVOKE,
};
use nv_stx_mgmt_api::dispatch::{ParamsField, PathParam};
use nv_stx_types::action::ActionId;
use nv_stx_types::id::IngressGroupId;

use super::super::cluster_session::evaluate::{self, SystemPermit, SystemRefused};
use super::*;

/// `GET S/ingress-groups/{ingress_group_id}` (CP-023's `ingress_groups::OP_GET`).
pub(crate) const OP_GET: &str = "system.ingress_groups.get";
/// `GET S/ingress-groups/{ingress_group_id}/frontend-config?frontend=<fe>` (CP-023's
/// `ingress_groups::OP_FRONTEND_CONFIG`).
pub(crate) const OP_FRONTEND_CONFIG: &str = "system.ingress_groups.frontend_config";
/// (S5.8 slice 2) `PUT S/ingress-groups/{ingress_group_id}` (CP-023's `ingress_groups::OP_UPDATE`).
pub(crate) const OP_UPDATE: &str = "system.ingress_groups.update";
/// (SEAM-06 §3.15.5) `GET S/time-policy` (CP-023's `time_policy::OP_GET`).
pub(crate) const OP_TIME_POLICY_GET: &str = "system.time_policy.get";
/// (SEAM-06 §3.15.5) `PATCH S/time-policy` (CP-023's `time_policy::OP_UPDATE`).
pub(crate) const OP_TIME_POLICY_UPDATE: &str = "system.time_policy.update";
/// The System rows' one path parameter (CP-023's `PARAM_INGRESS_GROUP_ID`).
pub(crate) const PARAM_INGRESS_GROUP_ID: &str = "ingress_group_id";
/// `frontend_config`'s one query parameter (CP-023's `QUERY_FRONTEND`).
pub(crate) const QUERY_FRONTEND: &str = "frontend";

/// A System row's query schema (the registry row's `openapi.query`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QueryRule {
    /// No query parameter.
    Empty,
    /// Exactly `frontend=<Token>` (SEAM-12 `Token`: 1-32 bytes, `^[a-z][a-z0-9_-]{0,31}$`).
    Frontend,
}

/// The query rule of a System row, `None` for any other row.
fn query_rule(operation: &str) -> Option<QueryRule> {
    match operation {
        OP_GET | OP_UPDATE | OP_TIME_POLICY_GET | OP_TIME_POLICY_UPDATE => Some(QueryRule::Empty),
        OP_FRONTEND_CONFIG => Some(QueryRule::Frontend),
        _ => None,
    }
}

/// Whether `row` is a System row this module serves.
pub(crate) fn is_system_row(row: &RouteSpec) -> bool {
    query_rule(row.operation.0).is_some()
}

/// (S5.8 slice 2) Whether `row` is a System row that writes (module docs, "The write").
pub(crate) fn is_system_write_row(row: &RouteSpec) -> bool {
    matches!(row.operation.0, OP_UPDATE | OP_TIME_POLICY_UPDATE)
}

/// The SEAM-14 action storage decides a System row by (module docs, "Authorization", "The time policy").
fn system_action(operation: &str) -> &'static str {
    match operation {
        OP_TIME_POLICY_GET => ACTION_SYSTEM_TIME_POLICY_READ,
        OP_TIME_POLICY_UPDATE => ACTION_SYSTEM_TIME_POLICY_UPDATE,
        OP_UPDATE => ACTION_SYSTEM_INGRESS_GROUPS_WRITE,
        _ => ACTION_SYSTEM_INGRESS_GROUPS_READ,
    }
}

/// `PATCH T/limits` (CP-023's `limits::OP_TENANT_UPDATE`): the one tenant row a system principal acts on (S4.2-B).
pub(crate) const OP_TENANT_LIMITS_UPDATE: &str = "tenants.limits.update";

/// (S3.6 slice 2) `POST T/users` (CP-023's `tenant_users::OPERATION`): a tenant user and its first S3 key.
pub(crate) const OP_TENANT_USERS_CREATE: &str = "tenants.users.create";

/// (S3.6 slice 3) `POST T/users/{user_id}/s3-credentials` (CP-023's `tenant_user_credentials::OPERATION`): one more S3
/// key of an existing tenant user, whose ID rides as path parameter [`PARAM_USER_ID`].
pub(crate) const OP_TENANT_USERS_S3_CREDENTIALS_CREATE: &str =
    "tenants.users.s3_credentials.create";

/// (S3.6 slice 3) The user row's one path parameter below the tenant (CP-023's `tenant_user_credentials::PARAM_USER_ID`).
pub(crate) const PARAM_USER_ID: &str = "user_id";

/// (S3.6 slice 4) `POST T/users/{user_id}/s3-credentials/{credential_id}/revoke` (CP-023's
/// `tenant_user_credential_revoke::OPERATION`): the revoke of one S3 key of a tenant user, whose user and credential IDs
/// ride as path parameters [`PARAM_USER_ID`] and [`PARAM_CREDENTIAL_ID`].
pub(crate) const OP_TENANT_USERS_S3_CREDENTIALS_REVOKE: &str =
    "tenants.users.s3_credentials.revoke";

/// (S3.6 slice 4) The credential row's path parameter below the user (CP-023's
/// `tenant_user_credential_revoke::PARAM_CREDENTIAL_ID`).
pub(crate) const PARAM_CREDENTIAL_ID: &str = "credential_id";

/// Whether `row` is a tenant row a system principal acts on (module docs, "The tenant limits change" and "The tenant
/// user create").
pub(crate) fn is_system_tenant_row(row: &RouteSpec) -> bool {
    system_tenant_action(row).is_some()
}

/// The System action storage evaluates for a tenant row a system principal acts on, `None` for any other row.
fn system_tenant_action(row: &RouteSpec) -> Option<&'static str> {
    match row.operation.0 {
        OP_TENANT_LIMITS_UPDATE => Some(ACTION_TENANT_LIMITS_UPDATE),
        OP_TENANT_USERS_CREATE => Some(ACTION_TENANTS_USERS_CREATE),
        OP_TENANT_USERS_S3_CREDENTIALS_CREATE => Some(ACTION_TENANTS_USERS_S3_CREDENTIALS_CREATE),
        OP_TENANT_USERS_S3_CREDENTIALS_REVOKE => Some(ACTION_TENANTS_USERS_S3_CREDENTIALS_REVOKE),
        _ => None,
    }
}

/// `POST S/role-bindings` (CP-023's `system_role_bindings::OPERATION`): the System super-admin grant (S4.2-C).
pub(crate) const OP_SYSTEM_ROLE_BINDINGS_CREATE: &str = "system.role_bindings.create";

/// Whether `row` is the System super-admin grant (module docs, "The System super-admin grant").
pub(crate) fn is_system_grant_row(row: &RouteSpec) -> bool {
    row.operation.0 == OP_SYSTEM_ROLE_BINDINGS_CREATE
}

/// What a System request checked before anything is sent.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SystemCall {
    /// The `[System]` target: the session's cluster.
    pub(crate) cluster: nv_stx_types::id::ClusterId,
    /// Field 6.
    pub(crate) path_params: Vec<PathParam>,
    /// Field 7.
    pub(crate) query: Vec<PathParam>,
}

/// The query string's parameters checked against `rule` (module docs, "Params").
fn query_params(raw: Option<&str>, rule: QueryRule) -> Result<Vec<PathParam>, Refused> {
    let invalid = || Refused::Field(ParamsField::Query.path());
    let mut out = Vec::new();
    for seg in raw
        .filter(|q| !q.is_empty())
        .into_iter()
        .flat_map(|q| q.split('&'))
    {
        // never more than the field's bound is collected, whatever the query holds
        if out.len() >= dispatch::MAX_PARAMS {
            return Err(invalid());
        }
        let (name, value) = seg.split_once('=').ok_or_else(invalid)?;
        out.push(PathParam {
            name: name.to_owned(),
            value: value.to_owned(),
        });
    }
    let ok = match rule {
        QueryRule::Empty => out.is_empty(),
        QueryRule::Frontend => matches!(
            out.as_slice(),
            [p] if p.name == QUERY_FRONTEND && nv_stx_net::haproxy::Token::new(&p.value).is_some()
        ),
    };
    if ok { Ok(out) } else { Err(invalid()) }
}

/// The checks of a System row before anything is sent (module docs: who, target, params).
///
/// # Errors
/// [`Refused`]: 412 (several `If-Match`), 421, `AUZ_DENIED`, the concealed not-found, 501, `MGT_FIELD_INVALID`.
pub(crate) fn system_call(
    session: &VerifiedClusterSession,
    input: &RouteInput<'_>,
) -> Result<SystemCall, Refused> {
    let rule = query_rule(input.row.operation.0).ok_or(Refused::Code(err::ERR_FEATURE_PLANNED))?;
    // SEAM-17 INV-MGT-11: several tags are 412 on every row; the row has no revision rule, so a single one is not read
    if input.if_match.is_err() {
        return Err(Refused::Code(err::ERR_REVISION_CONFLICT));
    }
    // SEAM-17 INV-MGT-03: a session of the other authority is misdirected (the established 421)
    let Audience::ClusterMgmt(cluster) = session.audience else {
        tracing::info!("cluster dispatch: a non-cluster session on a system row; misdirected");
        return Err(Refused::Code(nv_stx_errors::mgt::MGT_AUTHORITY_MISMATCH));
    };
    // SEAM-14 INV-AUZ-17: the cluster's system scope is never a tenant's (nv-stx3's ruling: system principals only)
    if session.principal_home != PrincipalHome::System {
        tracing::info!(
            cause = "tenant_principal",
            code = %auz::AUZ_DENIED,
            "cluster dispatch: a tenant principal on a system row; refused"
        );
        return Err(Refused::Code(auz::AUZ_DENIED));
    }
    // SEAM-17 INV-MGT-34: (SEAM-06 §3.15.5) the time-policy rows take no path parameter; any is planned, never ignored
    if matches!(
        input.row.operation.0,
        OP_TIME_POLICY_GET | OP_TIME_POLICY_UPDATE
    ) {
        if !input.params.is_empty() {
            return Err(Refused::Code(err::ERR_FEATURE_PLANNED));
        }
        let query = query_params(input.query, rule)?;
        dispatch::check_params(&[], &query).map_err(|f| Refused::Field(f.path()))?;
        return Ok(SystemCall {
            cluster,
            path_params: Vec::new(),
            query,
        });
    }
    // SEAM-17 INV-MGT-34: exactly the group's ID; any other path parameter is planned, never ignored
    let group = match input.params {
        [(PARAM_INGRESS_GROUP_ID, text)] => IngressGroupId::parse_text(text)
            .ok()
            .filter(|g| g.to_text() == *text)
            // SEAM-20 INV-ERR-06: an unparseable or non-canonical ID answers as an unknown group does
            .ok_or(Refused::Code(err::ERR_CONCEALED_NOT_FOUND))?,
        _ => return Err(Refused::Code(err::ERR_FEATURE_PLANNED)),
    };
    let path_params = vec![PathParam {
        name: PARAM_INGRESS_GROUP_ID.to_owned(),
        value: group.to_text(),
    }];
    let query = query_params(input.query, rule)?;
    dispatch::check_params(&path_params, &query).map_err(|f| Refused::Field(f.path()))?;
    Ok(SystemCall {
        cluster,
        path_params,
        query,
    })
}

impl ClusterDispatch {
    /// A System row for the verified `session` (module docs); `reresolve` verifies the session again after a `STALE`.
    ///
    /// # Errors
    /// [`Refused`].
    pub(super) fn run_system(
        &self,
        session: &VerifiedClusterSession,
        reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
        input: &RouteInput<'_>,
        request: &RequestId,
    ) -> Result<Routed, Refused> {
        let call = system_call(session, input)?;
        if is_system_write_row(input.row) {
            return self.run_system_write(session, reresolve, input, request, call);
        }
        let permit = self.system_permit(
            session,
            reresolve,
            system_action(input.row.operation.0),
            call.cluster,
            request,
            // SEAM-14 INV-AUZ-22: (nv-stx7's owner ruling, 18 November 2026) a second STALE follows a re-resolve that
            // validated the token again: a generation race, 409 AUZ_POLICY_CHANGED, never the token's 401
            Refused::Code(auz::AUZ_POLICY_CHANGED),
        )?;
        tracing::debug!(
            snapshot_ts = permit.snapshot_ts(),
            "cluster dispatch: storage allowed the system row; dispatching to CP-023"
        );
        let authority = AuthorityScope::Cluster(call.cluster);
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
            operation: input.row.operation.0.to_owned(),
            target_chain: vec![ScopeRef {
                kind: ScopeKind::System as i32,
                id: call.cluster.as_bytes().to_vec(),
            }],
            authority: Some(dispatch::AuthorityScope::from_domain(&authority)),
            principal: Some(dispatch::PrincipalContext::from_domain(&principal)),
            if_match: None,
            idempotency: None,
            body: Vec::new(),
            // the agent has no wall clock (XO ruling TT-A1): the handler's and storage's own caps bound it
            deadline_unix_ms: DEADLINE_NO_WALL_CLOCK,
            development_epoch: self.development_epoch(),
            principal_state_generation: permit.principal_state_generation(),
            path_params: call.path_params,
            query: call.query,
            // S4.14: the KMS hop rides only on the namespace key routes (keys_dispatch), never on a System row
            kms_admin: None,
        };
        if dispatch::check_request(&outer).is_err() {
            tracing::error!(
                "cluster dispatch: the system row's dispatch breaks its own schema; refused"
            );
            return Err(Refused::Code(err::ERR_INTERNAL));
        }
        self.send(session, input.row, &outer)
    }
}

impl ClusterDispatch {
    /// (S5.8 slice 2) A System write row for the verified `session` (module docs, "The write"), after `call`'s checks.
    ///
    /// # Errors
    /// [`Refused`].
    fn run_system_write(
        &self,
        session: &VerifiedClusterSession,
        reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
        input: &RouteInput<'_>,
        request: &RequestId,
        call: SystemCall,
    ) -> Result<Routed, Refused> {
        // the row's own refusals (body bound, If-Match, key) before storage is asked
        let mut outer = outer_request_acting(
            session,
            input,
            request,
            self.development_epoch(),
            Acting::SystemRow,
        )?;
        let permit = self.system_permit(
            session,
            reresolve,
            system_action(input.row.operation.0),
            call.cluster,
            request,
            // a mutation: the principal moved under the write is 409 AUZ_POLICY_CHANGED, retried fresh
            Refused::Code(auz::AUZ_POLICY_CHANGED),
        )?;
        tracing::debug!(
            snapshot_ts = permit.snapshot_ts(),
            "cluster dispatch: storage allowed the system write; dispatching to CP-023"
        );
        outer.path_params = call.path_params;
        outer.query = call.query;
        // field 14: the generation the ALLOW answered for (the re-resolved session's after a STALE)
        outer.principal_state_generation = permit.principal_state_generation();
        if dispatch::check_request(&outer).is_err() {
            tracing::error!(
                "cluster dispatch: the system write's dispatch breaks its own schema; refused"
            );
            return Err(Refused::Code(err::ERR_INTERNAL));
        }
        self.send(session, input.row, &outer)
    }

    /// Storage's System decision for `action` over `[System(cluster)]` (module docs, "Authorization"); a second
    /// `STALE` is answered `stale`.
    ///
    /// # Errors
    /// [`Refused`]: `AUZ_DENIED` for `CONCEALED`, `stale`, a session refusal's 401, a 503.
    fn system_permit(
        &self,
        session: &VerifiedClusterSession,
        reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
        action: &str,
        cluster: nv_stx_types::id::ClusterId,
        request: &RequestId,
        stale: Refused,
    ) -> Result<SystemPermit, Refused> {
        let action: ActionId = action
            .parse()
            .map_err(|_| Refused::Code(err::ERR_INTERNAL))?;
        // SEAM-14 INV-AUZ-22: only storage's explicit ALLOW, its echo checked, is permission; nothing goes to CP-023
        // before it
        match evaluate::authorize_system(
            &*self.storage,
            request,
            session,
            reresolve,
            &action,
            cluster,
        ) {
            Ok(p) => Ok(p),
            Err(SystemRefused::Concealed) => {
                // nv-stx7's addition (b): the client sees the tenant-principal deny byte for byte; the cause stays here
                tracing::info!(
                    cause = "evaluate_concealed",
                    evaluate_outcome = "CONCEALED",
                    action = %action.as_str(),
                    code = %auz::AUZ_DENIED,
                    "cluster dispatch: storage refused the system row; answered as the deny"
                );
                Err(Refused::Code(auz::AUZ_DENIED))
            }
            Err(SystemRefused::Stale) => {
                tracing::info!(
                    action = %action.as_str(),
                    "cluster dispatch: the principal moved twice during the system decision"
                );
                Err(stale)
            }
            Err(SystemRefused::Code(code)) if is_session_refusal(code) => {
                Err(Refused::Unauthenticated(code))
            }
            Err(SystemRefused::Code(code)) => Err(Refused::Code(code)),
        }
    }

    /// (S4.2-B) The tenant limits change for a system-principal `session` (module docs, "The tenant limits change");
    /// `reresolve` verifies the session again after a `STALE`.
    ///
    /// # Errors
    /// [`Refused`].
    pub(super) fn run_system_on_tenant(
        &self,
        session: &VerifiedClusterSession,
        reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
        input: &RouteInput<'_>,
        request: &RequestId,
    ) -> Result<Routed, Refused> {
        // the tenant row's own refusals (If-Match, key, body, the path's tenant) before storage is asked
        let mut outer = outer_request_acting(
            session,
            input,
            request,
            self.development_epoch(),
            Acting::SystemOnTenantRow,
        )?;
        let Audience::ClusterMgmt(cluster) = session.audience else {
            return Err(Refused::Code(auz::AUZ_DENIED));
        };
        // the row's own System action (never chosen by the request)
        let Some(action) = system_tenant_action(input.row) else {
            return Err(Refused::Code(auz::AUZ_DENIED));
        };
        let permit = self.system_permit(
            session,
            reresolve,
            action,
            cluster,
            request,
            // (S4.2-B, nv-stx7's ruling F) the principal moved under the change: 409 AUZ_POLICY_CHANGED, retried fresh
            Refused::Code(auz::AUZ_POLICY_CHANGED),
        )?;
        tracing::debug!(
            snapshot_ts = permit.snapshot_ts(),
            action,
            "cluster dispatch: storage allowed the system principal's tenant row; dispatching to CP-023"
        );
        // field 14: the generation the ALLOW answered for (the re-resolved session's after a STALE)
        outer.principal_state_generation = permit.principal_state_generation();
        self.send(session, input.row, &outer)
    }
}

/// A re-resolve's refusal of the session, or a second `STALE`: the 401 of its code, as the session check's own.
fn is_session_refusal(code: ErrorCode) -> bool {
    [
        auz::AUZ_TOKEN_INVALID,
        auz::AUZ_TOKEN_EXPIRED,
        auz::AUZ_SESSION_REVOKED,
        auz::AUZ_PRINCIPAL_INACTIVE,
    ]
    .contains(&code)
}

#[cfg(test)]
#[path = "cluster_dispatch_system_tests.rs"]
mod tests;
