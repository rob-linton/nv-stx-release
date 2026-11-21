//! S4.14: the agent's side of the cluster key routes, on the pattern of [`super::racks_dispatch`] (nv-stx7's SEAM-17
//! ruling R1, SEAM-16 ruling R1b of 16 November 2026): `GET /v1/namespaces/{namespace_id}/keys` (operation
//! `namespaces.keys.list`, action `mgmt:namespaces.keys.list`) and `GET /v1/namespaces/{namespace_id}/keys/{key_id}`
//! (operation `namespaces.keys.get`, action `mgmt:namespaces.keys.get`), both held by `namespace.key-admin` and both
//! SEAM-22 op `0x0228`.
//!
//! - **The op first.** The agent builds the SEAM-22 `op_body` itself from nothing of the HTTP request but the path (no
//!   query, no body), and takes its SHA-256: `GetKeyBody { sub_op: LIST }` for the list, `GetKeyBody { key_id, sub_op:
//!   GET, after_version: 0 }` for the item, whose `{key_id}` must be `ky_` text (else 400 `DM_INVALID_ID` before
//!   anything is asked of storage or sent to CP-023).
//! - **Authorization with `kms_op`.** Storage's `internal.auz.evaluate` is asked for the row's action on
//!   `[the principal's home tenant, the path's namespace]`, with request field 5 `kms_op` = (op `0x0228`, that digest,
//!   the verified session's ID). Only an explicit `ALLOW` whose echo matched and that carries storage's
//!   `KmsAdminAssertion` (result field 4) is permission ([`super::cluster_session::evaluate::authorize_kms`]);
//!   `CONCEALED` is the concealed 404, an `UNAVAILABLE` (no mint included) its 503.
//! - **The hop.** Then, and only then, one `DISPATCH` to CP-023 (`ProductAdmin`) carrying `DispatchRequest.kms_admin`
//!   (field 15): the op, the exact `op_body` the digest covered and the assertion as storage minted it. This module is
//!   the only place the agent sets field 15 (`cluster_dispatch` never does, and refuses it on a nested request).
//!   CP-023 has no host methods on this route: a nested request is a protocol violation.
//! - **The answer.** CP-023 answers the KMS's `KmsAdminResult` unchanged; the agent maps it to JSON: status OK with a
//!   `ListKeysAnswer` is 200 `KeyList` (`key_id` in `ky_` text form, versions as decimal strings, `more`), one with a
//!   `GetKeyAnswer` of the asked lineage 200 `KeyDetail` (the same fields, its versions and their states); the KMS's
//!   own `AUZ_DENIED` is a 403 and `AUZ_NOT_FOUND` a 404, and every other KMS refusal (sealed, not the leader, no
//!   trusted time, ...) a retryable 503 `ERR_DEPENDENCY_UNAVAILABLE` ([`kms_refusal`]; the KMS's code name is logged,
//!   never the principal); anything else is 503.
//!   Nothing logged here names the principal, the session, the assertion or a key ID.
//! - **Rotate and revoke (S4.14 PR B).** `POST …/keys/{key_id}/rotate` (op `0x0220`, `RotateKeyBody { key_id, sub_op:
//!   ROTATE }`, no request body) and `POST …/keys/{key_id}/revoke` (op `0x0222`, `RevokeKeyBody` from the strict body
//!   `{"version": "<u64>", "reason": "<name>"}`, else 422 `MGT_FIELD_INVALID`) take the same path with their own action
//!   and op; storage mints only for the op of the action it decided. Both require one `Idempotency-Key` (400
//!   `ERR_IDEMPOTENCY_KEY_REQUIRED` / `_INVALID` before anything is asked). The `DISPATCH` carries its SEAM-20 binding
//!   (field 9); CP-023 derives the KMS `request_id` from its key fingerprint, so a retry answers what the KMS committed.
//!   200 `KeyChanged` is `{key_id, change, audit_index}`; the KMS's `KMS_STATE_CONFLICT` and
//!   `ERR_IDEMPOTENCY_KEY_REUSED` are 409.

use std::sync::Arc;

use nv_stx_auth::cluster_session::VerifiedClusterSession;
use nv_stx_auth::realm::Audience;
use nv_stx_errors::idempotency::{ActorScope, AuthorityScope as BindingAuthority, BindingTuple};
use nv_stx_errors::{ErrorCode, auz, dm, err, ext, mgt};
use nv_stx_extension_api::provider_channel::host::{NestedAnswer, NestedRequest};
use nv_stx_kms_proto::admin::{
    self as kms, GetKeyAnswer, GetKeyBody, KmsAdminResult, ListKeysAnswer, RevokeKeyBody,
    RotateKeyBody, STATUS_OK, STATUS_REFUSED,
};
use nv_stx_kms_proto::messages::Body as _;
use nv_stx_mgmt_api::dispatch::{
    self, DEADLINE_NO_WALL_CLOCK, DispatchRequest, IdempotencyBinding, KmsAdminHop, ScopeKind,
    ScopeRef,
};
use nv_stx_mgmt_api::route::{ActionSelector, BodyKind, IdempotencyRule};
use nv_stx_types::action::ActionId;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{KeyId, NamespaceId, RequestId};
use nv_stx_types::principal::{AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome};

use super::cluster_dispatch::{
    CLUSTER_SESSION_CREDENTIAL_GENERATION, Refused, RouteFailure, RouteHandler, RouteInput, Routed,
    actor_key_digest,
};
use super::cluster_session::StorageScc;
use super::cluster_session::evaluate::{self, KeyRouteOp, PathTarget};

/// The list route's operation (the registry row's, and CP-023's `kms_admin::KEYS_LIST_OPERATION`).
pub(crate) const OPERATION: &str = "namespaces.keys.list";
/// The item route's operation (the registry row's, and CP-023's `kms_admin::KEYS_GET_OPERATION`).
pub(crate) const GET_OPERATION: &str = "namespaces.keys.get";

/// The rotation route's operation (S4.14 PR B; the registry row's, and CP-023's `kms_admin::KEYS_ROTATE_OPERATION`).
pub(crate) const ROTATE_OPERATION: &str = "namespaces.keys.rotate";
/// The revocation route's operation (S4.14 PR B; the registry row's, and CP-023's `kms_admin::KEYS_REVOKE_OPERATION`).
pub(crate) const REVOKE_OPERATION: &str = "namespaces.keys.revoke";

/// Which key route a row is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyRoute {
    List,
    Get,
    Rotate,
    Revoke,
}

impl KeyRoute {
    fn of(operation: &str) -> Option<Self> {
        Some(match operation {
            OPERATION => Self::List,
            GET_OPERATION => Self::Get,
            ROTATE_OPERATION => Self::Rotate,
            REVOKE_OPERATION => Self::Revoke,
            _ => return None,
        })
    }

    /// The SEAM-22 §3.19 op the route carries.
    fn op(self) -> u32 {
        match self {
            Self::List | Self::Get => kms::OP_GET_KEY,
            Self::Rotate => kms::OP_ROTATE_KEY,
            Self::Revoke => kms::OP_REVOKE_KEY,
        }
    }

    /// Whether the route changes key state (its registry row requires an `Idempotency-Key`).
    fn keyed(self) -> bool {
        matches!(self, Self::Rotate | Self::Revoke)
    }
}

/// Whether `operation` is a key route this module serves (the session's routing, which never sends one elsewhere).
pub(crate) fn is_key_operation(operation: &str) -> bool {
    KeyRoute::of(operation).is_some()
}

/// The rotation op's `op_body` for `key` (S4.14 PR B): built by the agent alone, from the path.
///
/// # Errors
/// `ERR_INTERNAL` if the body does not encode.
pub(crate) fn rotate_op_body(key: KeyId) -> Result<Vec<u8>, ErrorCode> {
    RotateKeyBody {
        key_id: key.as_bytes().to_vec(),
        sub_op: kms::ROTATE_SUB_OP_ROTATE,
    }
    .encode_body()
    .map(|b| b.to_vec())
    .map_err(|_| err::ERR_INTERNAL)
}

/// The SEAM-22 §3.11 revocation reason codes the route takes by name (1..=7). Billing and licensing are no reason to
/// revoke (SEAM-22 INV-KMS-21) and have no name here.
const REVOCATION_REASONS: [(&str, u32); 7] = [
    ("security_incident", 1),
    ("key_compromised", 2),
    ("admission_revoked", 3),
    ("namespace_suspended", 4),
    ("member_removed", 5),
    ("policy_change", 6),
    ("operator_request", 7),
];

/// The revocation op's `op_body` for `key` from the request body `KeyRevoke` (S4.14 PR B): exactly `{"version":
/// "<u64 ≥ 1>", "reason": "<name>"}`, nothing else.
///
/// # Errors
/// `MGT_FIELD_INVALID` (422) for any other body; `ERR_INTERNAL` if the op body does not encode.
pub(crate) fn revoke_op_body(key: KeyId, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
    let invalid = mgt::MGT_FIELD_INVALID;
    // strict: a duplicate member, trailing bytes or a null is no body this route takes
    let v = nv_stx_package::json::parse_strict(body, false).map_err(|_| invalid)?;
    let o = v.as_object().ok_or(invalid)?;
    if o.len() != 2 {
        return Err(invalid);
    }
    let version = o
        .get("version")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit()))
        .filter(|s| !s.starts_with('0'))
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or(invalid)?;
    let reason = o
        .get("reason")
        .and_then(serde_json::Value::as_str)
        .and_then(|r| REVOCATION_REASONS.iter().find(|(n, _)| *n == r))
        .map(|(_, c)| *c)
        .ok_or(invalid)?;
    RevokeKeyBody {
        key_id: key.as_bytes().to_vec(),
        version,
        reason,
    }
    .encode_body()
    .map(|b| b.to_vec())
    .map_err(|_| err::ERR_INTERNAL)
}

/// The list op's `op_body` (module docs): built by the agent alone.
///
/// # Errors
/// `ERR_INTERNAL` if the body does not encode.
pub(crate) fn list_op_body() -> Result<Vec<u8>, ErrorCode> {
    GetKeyBody {
        key_id: Vec::new(),
        after_version: 0,
        sub_op: kms::KEY_QUERY_LIST,
    }
    .encode_body()
    .map(|b| b.to_vec())
    .map_err(|_| err::ERR_INTERNAL)
}

/// The item op's `op_body` for `key` (module docs): built by the agent alone, from the first version.
///
/// # Errors
/// `ERR_INTERNAL` if the body does not encode.
pub(crate) fn get_op_body(key: KeyId) -> Result<Vec<u8>, ErrorCode> {
    GetKeyBody {
        key_id: key.as_bytes().to_vec(),
        after_version: 0,
        sub_op: kms::KEY_QUERY_GET,
    }
    .encode_body()
    .map(|b| b.to_vec())
    .map_err(|_| err::ERR_INTERNAL)
}

/// The agent's side of the key routes: CP-023's management session and storage's SCC.
pub(crate) struct KeysDispatch {
    handler: Arc<dyn RouteHandler>,
    storage: Arc<dyn StorageScc>,
}

impl KeysDispatch {
    pub(crate) fn new(handler: Arc<dyn RouteHandler>, storage: Arc<dyn StorageScc>) -> Self {
        Self { handler, storage }
    }

    /// Runs `input` for the verified `session` as request `request` (module docs); `reresolve` verifies the session
    /// again after a `STALE` answer. Blocking.
    ///
    /// # Errors
    /// [`Refused`]: `ERR_CONCEALED_NOT_FOUND` (concealed, or a path namespace that does not parse), `AUZ_DENIED` (a
    /// system principal, or the KMS's refusal), the evaluate's own codes, `EXT_PROVIDER_UNAVAILABLE`.
    pub(crate) fn run(
        &self,
        session: &VerifiedClusterSession,
        reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
        input: &RouteInput<'_>,
        request: &RequestId,
    ) -> Result<Routed, Refused> {
        let row = input.row;
        let early = |reason: &'static str, code: ErrorCode| {
            tracing::warn!(
                f.route = row.path_template,
                f.reason = reason,
                f.code = code.name().unwrap_or("unregistered"),
                "keys route: refused before the evaluate"
            );
            Refused::Code(code)
        };
        // SEAM-17 INV-MGT-34: list, item, rotate and revoke are the key rows served; another is planned (501), never a
        // no-op
        let Some(route) = KeyRoute::of(row.operation.0) else {
            return Err(early("operation_not_served", err::ERR_FEATURE_PLANNED));
        };
        // SEAM-17 INV-MGT-10: the body bound is judged before anything runs
        // SEAM-20 INV-ERR-24: and so is the Idempotency-Key
        if let BodyKind::Json { max_bytes } = row.body
            && input.body.len() > max_bytes as usize
        {
            tracing::warn!(
                f.route = row.path_template,
                f.reason = "body_too_large",
                "keys route: refused before the evaluate"
            );
            return Err(Refused::Status(err::ERR_LIMIT_EXCEEDED, 413));
        }
        let idempotency_key = match (route.keyed(), row.idempotency, input.idempotency_key) {
            (false, IdempotencyRule::NotApplicable, _) => None,
            (true, IdempotencyRule::Required, Ok(Some(k))) => Some(k),
            (true, IdempotencyRule::Required, Ok(None)) => {
                return Err(early(
                    "idempotency_key_missing",
                    err::ERR_IDEMPOTENCY_KEY_REQUIRED,
                ));
            }
            (true, IdempotencyRule::Required, Err(())) => {
                return Err(early(
                    "idempotency_key_several",
                    err::ERR_IDEMPOTENCY_KEY_INVALID,
                ));
            }
            // a registry row out of step with the route this module serves
            _ => return Err(early("idempotency_rule_unexpected", err::ERR_INTERNAL)),
        };
        let key_fingerprint = idempotency_key
            .map(|k| {
                nv_stx_errors::idempotency::key_fingerprint_input(k.as_bytes())
                    .map(|i| {
                        nv_stx_errors::idempotency::key_fingerprint(&nv_stx_package::sha256(&i))
                    })
                    .ok_or_else(|| {
                        early("idempotency_key_invalid", err::ERR_IDEMPOTENCY_KEY_INVALID)
                    })
            })
            .transpose()?;
        let Audience::ClusterMgmt(cluster) = session.audience else {
            return Err(early("audience_not_cluster", auz::AUZ_DENIED));
        };
        let PrincipalHome::Tenant(tenant) = session.principal_home else {
            return Err(early("system_principal", auz::AUZ_DENIED));
        };
        // SEAM-14 INV-AUZ-15: the namespace is the matched path's; nothing of the query or body is read
        let namespace = |ns: &str| {
            NamespaceId::parse_text(ns)
                .map_err(|_| early("namespace_id_unparsable", err::ERR_CONCEALED_NOT_FOUND))
        };
        // the item's `{key_id}` is checked before anything is asked: a malformed one is never sent on
        let (namespace, key) = match (route, input.params) {
            (KeyRoute::List, [("namespace_id", ns)]) => (namespace(ns)?, None),
            (
                KeyRoute::Get | KeyRoute::Rotate | KeyRoute::Revoke,
                [("namespace_id", ns), ("key_id", k)],
            ) => {
                let namespace = namespace(ns)?;
                let key = KeyId::parse_text(k)
                    .map_err(|_| early("key_id_unparsable", dm::DM_INVALID_ID))?;
                (namespace, Some(key))
            }
            _ => return Err(early("path_params_unexpected", err::ERR_FEATURE_PLANNED)),
        };
        let ActionSelector::Fixed(action) = row.action;
        let action: ActionId = action
            .0
            .parse()
            .map_err(|_| early("action_unparsable", err::ERR_INTERNAL))?;
        let target = PathTarget { tenant, namespace };
        // the op body comes from the path alone, and for a revocation from its strict two-member body
        let op_body = match (route, key) {
            (KeyRoute::List, None) => list_op_body(),
            (KeyRoute::Get, Some(key)) => get_op_body(key),
            (KeyRoute::Rotate, Some(key)) => rotate_op_body(key),
            (KeyRoute::Revoke, Some(key)) => revoke_op_body(key, input.body),
            _ => Err(err::ERR_INTERNAL),
        }
        .map_err(|code| early("op_body", code))?;
        let op = KeyRouteOp {
            op: u16::try_from(route.op()).map_err(|_| Refused::Code(err::ERR_INTERNAL))?,
            op_digest: nv_stx_package::sha256(&op_body),
        };
        // SEAM-14 INV-AUZ-22: only storage's explicit ALLOW with its assertion is permission; nothing goes to CP-023
        // otherwise
        let (permit, assertion) = match evaluate::authorize_kms(
            &*self.storage,
            request,
            session,
            reresolve,
            &action,
            target,
            op,
        ) {
            Ok(p) => p,
            Err(evaluate::Refused::Concealed) => {
                tracing::info!(
                    f.route = row.path_template,
                    f.decision = "concealed",
                    "keys route: evaluate decided"
                );
                return Err(Refused::Code(err::ERR_CONCEALED_NOT_FOUND));
            }
            Err(evaluate::Refused::Code(code)) => {
                tracing::warn!(
                    f.route = row.path_template,
                    f.decision = "refused",
                    f.code = code.name().unwrap_or("unregistered"),
                    "keys route: evaluate decided"
                );
                return Err(Refused::Code(code));
            }
        };
        tracing::info!(
            f.route = row.path_template,
            f.decision = "allow",
            f.policy_generation = permit.policy_generation(),
            f.assertion_len = assertion.len(),
            "keys route: evaluate allowed with its assertion; dispatching to CP-023"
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
        // SEAM-17 INV-MGT-10: a rotate or revoke binds its key to the authority, the actor, the operation, the target
        // and the body (SEAM-20 §3.16). CP-023 names the KMS request by the key's fingerprint, so a retry is the KMS's
        // committed answer (SEAM-22 RequestDedup) and the same key with another body its ERR_IDEMPOTENCY_KEY_REUSED
        let idempotency = match (idempotency_key, key_fingerprint) {
            (Some(k), Some(key_fingerprint)) => {
                let binding = BindingTuple {
                    authority_scope: BindingAuthority::Cluster,
                    authority_id: *cluster.as_bytes(),
                    actor_scope: ActorScope::Tenant(*tenant.as_bytes()),
                    actor: *session.principal_id.as_bytes(),
                    operation_id: row.operation.0,
                    target: input.path,
                    if_match: None,
                    schema_digest: None,
                    body_digest: super::idempotency::body_digest(input.body),
                }
                .digest_input()
                .map_err(|_| Refused::Code(err::ERR_INTERNAL))?;
                Some(IdempotencyBinding {
                    key_fingerprint: key_fingerprint.to_vec(),
                    binding_digest: nv_stx_package::sha256(&binding).to_vec(),
                    actor_key_digest: actor_key_digest(session.principal_id.as_bytes(), k).to_vec(),
                })
            }
            _ => None,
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
            idempotency,
            body: Vec::new(),
            deadline_unix_ms: DEADLINE_NO_WALL_CLOCK,
            principal_state_generation: permit.principal_state_generation(),
            development_epoch: 0,
            // Rule (SEAM-16 provider egress, CP-023 KMS hop): field 15 only here, only from this ALLOW
            kms_admin: Some(KmsAdminHop {
                kms_op: route.op(),
                op_body,
                authorization_assertion: assertion,
            }),
            // S5.8 slice 1: only a System row fills a query
            query: Vec::new(),
        };
        let mut no_relay = |_: &[u8; 32], _: NestedRequest<'_>| {
            tracing::warn!(
                "keys route: CP-023 sent a nested request on a key route; session closed"
            );
            NestedAnswer::Violation("a key route has no host methods")
        };
        match self.handler.dispatch(
            nv_stx_mgmt_api::discovery::ProviderRole::ProductAdmin,
            &outer,
            &mut no_relay,
        ) {
            Ok(r) if r.status == 200 => match (route, key) {
                (KeyRoute::List, _) => key_list(&r.body),
                (KeyRoute::Get, Some(key)) => key_detail(&r.body, key),
                (KeyRoute::Rotate, Some(key)) => key_changed(&r.body, key, "rotated"),
                (KeyRoute::Revoke, Some(key)) => key_changed(&r.body, key, "revoked"),
                _ => Err(Refused::Code(err::ERR_INTERNAL)),
            }
            .map(|b| Routed::Ok(200, b, None)),
            Ok(r) => {
                tracing::warn!(
                    f.route = row.path_template,
                    f.status = r.status,
                    "keys route: CP-023 answered non-200"
                );
                Ok(Routed::Problem(
                    u16::try_from(r.status).unwrap_or(500),
                    r.body,
                ))
            }
            Err(RouteFailure::NotSent | RouteFailure::Unknown) => {
                tracing::warn!(
                    f.route = row.path_template,
                    "keys route: CP-023 dispatch failed; 503"
                );
                Err(Refused::Code(ext::EXT_PROVIDER_UNAVAILABLE))
            }
            Err(RouteFailure::Refused(code)) => Err(Refused::Code(code)),
        }
    }
}

/// The route's code for a KMS refusal (`KmsAdminResult.detail` carries the KMS's code name). Only the KMS's own
/// authorization decision is final: `AUZ_DENIED` stays a 403 and `AUZ_NOT_FOUND` a 404. Every other refusal
/// (sealed, not the leader, no trusted time, a stale feed, an assertion the KMS could not accept from an authorized
/// caller, an internal error, a code this agent does not know) is the KMS being unable to answer, never a denial of
/// the caller: 503 `ERR_DEPENDENCY_UNAVAILABLE`, retryable (pilot review H1). (S4.14 PR B) Two refusals of a rotate or
/// revoke are the caller's to fix and keep their code: `KMS_STATE_CONFLICT` (the version cannot make that transition,
/// 409) and `ERR_IDEMPOTENCY_KEY_REUSED` (the key came back with another request, 409).
pub(crate) fn kms_refusal(detail: &str) -> ErrorCode {
    match detail {
        "AUZ_DENIED" => auz::AUZ_DENIED,
        "AUZ_NOT_FOUND" => auz::AUZ_NOT_FOUND,
        "KMS_STATE_CONFLICT" => nv_stx_errors::kms::KMS_STATE_CONFLICT,
        "ERR_IDEMPOTENCY_KEY_REUSED" => err::ERR_IDEMPOTENCY_KEY_REUSED,
        _ => err::ERR_DEPENDENCY_UNAVAILABLE,
    }
}

/// A KMS answer the route cannot render: 503 `EXT_PROVIDER_UNAVAILABLE`, its reason logged.
fn unavailable(why: &'static str) -> Refused {
    tracing::warn!(
        f.reason = why,
        "keys route: the KMS answer is not this route's answer; 503"
    );
    Refused::Code(ext::EXT_PROVIDER_UNAVAILABLE)
}

/// The `body` of a `KmsAdminResult` with status OK.
///
/// # Errors
/// [`kms_refusal`]'s code for the KMS's refusal; `EXT_PROVIDER_UNAVAILABLE` for anything else that is not OK.
fn kms_answer(result: &[u8]) -> Result<Vec<u8>, Refused> {
    kms_ok(result).map(|r| r.body)
}

/// The `KmsAdminResult` with status OK.
///
/// # Errors
/// As [`kms_answer`].
fn kms_ok(result: &[u8]) -> Result<KmsAdminResult, Refused> {
    let r = KmsAdminResult::decode_body(result).map_err(|_| unavailable("result"))?;
    match r.status {
        STATUS_OK => Ok(r),
        STATUS_REFUSED => {
            let code = kms_refusal(r.detail.as_str());
            tracing::warn!(
                f.kms_code = r.detail.as_str(),
                "keys route: the KMS refused"
            );
            Err(Refused::Code(code))
        }
        _ => Err(unavailable("status")),
    }
}

/// The `ky_` text of a 16-byte `KeyId` from a KMS answer.
fn key_text(key_id: &[u8]) -> Result<String, Refused> {
    <[u8; 16]>::try_from(key_id)
        .ok()
        .and_then(|b| KeyId::from_bytes(b).ok())
        .map(|id| id.to_text())
        .ok_or_else(|| unavailable("key_id"))
}

/// The JSON `KeyList` of a `KmsAdminResult` (module docs, "The answer").
///
/// # Errors
/// [`kms_refusal`]'s code for the KMS's refusal; `EXT_PROVIDER_UNAVAILABLE` for anything that is not a list answer.
pub(crate) fn key_list(result: &[u8]) -> Result<Vec<u8>, Refused> {
    let body = kms_answer(result)?;
    let list = ListKeysAnswer::decode_body(&body).map_err(|_| unavailable("body"))?;
    let mut keys = Vec::with_capacity(list.keys.len());
    for k in &list.keys {
        keys.push(serde_json::json!({
            "key_id": key_text(&k.key_id)?,
            "current_active": k.current_active.to_string(),
            "next_version": k.next_version.to_string(),
        }));
    }
    serde_json::to_vec(&serde_json::json!({ "keys": keys, "more": list.more }))
        .map_err(|_| unavailable("json"))
}

/// The JSON name of a SEAM-22 §3.7 key version state code (`KeyVersionInfo.state`, checked 1..=6 by the decoder).
fn version_state(code: u32) -> Option<&'static str> {
    Some(match code {
        1 => "active",
        2 => "decrypt_only",
        3 => "retired",
        4 => "revoked",
        5 => "destroy_pending",
        6 => "destroyed",
        _ => return None,
    })
}

/// The JSON `KeyDetail` of a `KmsAdminResult` answering `GetKey` for `key` (module docs, "The answer"): the lineage's
/// `key_id`, `current_active` and `next_version` as `KeyList` renders them, its versions (decimal strings) with their
/// states, and `more`.
///
/// # Errors
/// [`kms_refusal`]'s code for the KMS's refusal; `EXT_PROVIDER_UNAVAILABLE` for anything that is not the asked
/// lineage's answer.
pub(crate) fn key_detail(result: &[u8], key: KeyId) -> Result<Vec<u8>, Refused> {
    let body = kms_answer(result)?;
    let detail = GetKeyAnswer::decode_body(&body).map_err(|_| unavailable("body"))?;
    if detail.key_id.as_slice() != key.as_bytes().as_slice() {
        return Err(unavailable("key_id_not_asked"));
    }
    let mut versions = Vec::with_capacity(detail.versions.len());
    for v in &detail.versions {
        versions.push(serde_json::json!({
            "version": v.version.to_string(),
            "state": version_state(v.state).ok_or_else(|| unavailable("state"))?,
        }));
    }
    serde_json::to_vec(&serde_json::json!({
        "key_id": key.to_text(),
        "current_active": detail.current_active.to_string(),
        "next_version": detail.next_version.to_string(),
        "versions": versions,
        "more": detail.more,
    }))
    .map_err(|_| unavailable("json"))
}

/// The JSON `KeyChanged` of a `KmsAdminResult` answering `RotateKey` or `RevokeKey` for `key` (S4.14 PR B): `key_id`,
/// `change` (`rotated` or `revoked`) and the KMS's K1 `audit_index` as a decimal string. The KMS answers both ops with
/// an empty body.
///
/// # Errors
/// [`kms_refusal`]'s code for the KMS's refusal; `EXT_PROVIDER_UNAVAILABLE` for anything else that is not an empty OK.
pub(crate) fn key_changed(
    result: &[u8],
    key: KeyId,
    change: &'static str,
) -> Result<Vec<u8>, Refused> {
    let r = kms_ok(result)?;
    if !r.body.is_empty() {
        return Err(unavailable("body"));
    }
    serde_json::to_vec(&serde_json::json!({
        "key_id": key.to_text(),
        "change": change,
        "audit_index": r.audit_index.to_string(),
    }))
    .map_err(|_| unavailable("json"))
}

#[cfg(test)]
#[path = "keys_dispatch_tests.rs"]
mod tests;
