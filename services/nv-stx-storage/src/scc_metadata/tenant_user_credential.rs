//! S3.6 slice 3: CP-019's answer to CP-023's forwarded `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials`,
//! `metadata.tenant_user.s3_credential.create`, behind the supervisor-channel checks and allowlist of every metadata
//! dispatch ([`super::allowed`]: CP-023 under 0x0101 only). It adds one S3 credential to an existing tenant user, in one
//! namespace of the path's tenant the user is an Active member of (SEAM-03 owner nv-stx's rulings Q1 and Q2', SEAM-14
//! owner nv-stx7's rulings Q1-Q5, 20 November 2026). Shaped as [`super::tenant_user`]'s create:
//!
//! - **Input**, checked before anything is granted, read or written: `target_chain` exactly `[Tenant(t)]`; the body the
//!   namespace's 16 bytes, then the user's 16 bytes (CP-023 parsed both, the user from the path); fields 4, 9 and 14
//!   (`ERR_MALFORMED_MESSAGE` without them, or for any other body).
//! - **Sealer.** Without an `s3-credential-seal` ring holding an `Active` member the add is refused
//!   `AUZ_DEPENDENCY_UNAVAILABLE` (retryable) before any grant or identifier is minted (nv-stx7's Q3).
//! - **Evaluation**, as the create's: storage runs the System decision of `mgmt:tenants.users.s3_credentials.create` for
//!   the dispatch's principal on the rows it reads under the same CP-023-only read grant, and seals its `ALLOW` as
//!   `SystemWriteAllow`. Only `system.super-admin` holds the action (nv-stx7's Q4; the tenant administrator's,
//!   namespace.admin's and the user's own grants are deferred). Authorization runs first: an unauthorized caller is
//!   `AUZ_DENIED` whether or not the user exists, never told which.
//! - **Write.** A new credential, the CommitId and the secret are drawn by the create's own draw
//!   ([`crate::exec::serve::mint_credential_material`], the user given, never drawn); the kernel's
//!   `mint_tenant_user_s3_credential_grant` consumes the allow into a one-use grant whose op names the user (nv-stx's
//!   Q1), and its scope ([`MetadataScope::for_tenant_user_s3_credential_create`]) reaches that user's own mirror row of
//!   the namespace by one locked point read (Q2'). CP-019's `add_tenant_user_credential` re-reads the actor's `0x04` and
//!   the binding's `0x06` as the create does, checks the namespace is that tenant's and `Active` and the user is an
//!   `Active` member homed in the tenant (each refused alike, concealed, nothing written), then inserts the `0x08` and
//!   `0x45` rows if absent (a collision is refused, nothing written), the `auz.s3_credential.created` T1 outbox row
//!   (0x00010008, A1, the namespace's stream) and the actor's `0x0B` record, in one transaction.
//! - **Answer.** 201 `{credential_id, access_key_id, secret}` with the T1 `AuditRef`; the secret is in this answer only
//!   (never logged, audited, traced or stored for replay). A replay under the same key and digest answers the first
//!   credential with `secret: null` and `secret_status: "already_delivered"` (nv-stx7's Q2). The credential limit of
//!   SEAM-14's [PROPOSED] row is not enforced (nv-stx7's Q4; MINOR-LOG). `MD_AMBIGUOUS_COMMIT` carries the CommitId
//!   to reconcile by.

use std::io;

use nv_stx_auth::s3cred::SecretSealer;
use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
use nv_stx_cp_019_tikv_metadata::principal_admin::{
    CreatedIds, TenantUserCreated, add_tenant_user_credential,
};
use nv_stx_cp_019_tikv_metadata::system_authz::read_system_authz;
use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{NamespaceId, PrincipalId, TenantId};
use prost::Message as _;

use super::ingress_groups::{origin_ref, problem};
use super::tenant_user::{TenantUserEvent, time_of};
use super::{Caller, caller_of, profile_stream};
use crate::scc_session::SessionResolveDeps;

/// One more S3 credential of an existing tenant user (S3.6 slice 3).
pub(crate) const OP_TENANT_USER_CREDENTIAL_CREATE: &str =
    "metadata.tenant_user.s3_credential.create";

/// The route's registry operation (SEAM-17), recorded in the idempotency record and the audit details.
const OPERATION: &str = "tenants.users.s3_credentials.create";
/// The route's registry `audit_code` (SEAM-17; the event's `action`).
pub(crate) const ACTION: u32 = 147;

/// An add's request, checked before anything is granted, read or written (module docs, "Input").
#[derive(Debug)]
struct AddInput {
    scope: NamespaceScope,
    user: PrincipalId,
    caller: Caller,
}

/// `request`'s [`AddInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for a target chain other than `[Tenant]`, a body other than a non-zero 16-byte `NamespaceId`
/// then a non-zero 16-byte `PrincipalId`, or an absent or malformed field 4, 9 or 14.
fn add_input(request: &DispatchRequest) -> Result<AddInput, ErrorCode> {
    let [t] = request.target_chain.as_slice() else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    if t.kind != ScopeKind::Tenant as i32 {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let tenant = <[u8; 16]>::try_from(t.id.as_slice())
        .ok()
        .and_then(|b| TenantId::from_bytes(b).ok())
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let (Some(ns), Some(user)) = (request.body.get(..16), request.body.get(16..)) else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    let namespace = <[u8; 16]>::try_from(ns)
        .ok()
        .and_then(|b| NamespaceId::from_bytes(b).ok())
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let user = <[u8; 16]>::try_from(user)
        .ok()
        .and_then(|b| PrincipalId::from_bytes(b).ok())
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    // fields 4, 9 and 14 (SEAM-17 §3.2.1): without them nothing is attributable, replayable or evaluated
    let caller = caller_of(request).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    Ok(AddInput {
        scope: NamespaceScope { tenant, namespace },
        user,
        caller,
    })
}

/// The add's `auz.s3_credential.created` event (kind 0x00010008, T1, the namespace's stream, outbox partition 0): the
/// create's envelope ([`TenantUserEvent`]) with this route's kind, action and details.
fn credential_event(
    base: &TenantUserEvent,
    ids: &CreatedIds<'_>,
) -> nv_stx_telemetry::audit::proto::AuditEvent {
    use nv_stx_telemetry::audit::proto::{self, audit_details::Details};
    let mut event = base.event(ids);
    event.kind_code = nv_stx_telemetry::audit::kinds::AUZ_S3_CREDENTIAL_CREATED;
    event.action = ACTION;
    event.details = Some(proto::AuditDetails {
        // SEAM-14 INV-AUZ-42: the IDs and the access key ID only; never the secret, its hash or the sealed blob
        details: Some(Details::AuzS3CredentialCreated(
            proto::AuzS3CredentialCreated {
                common: Some(proto::MgtCommon {
                    origin: proto::MgtOrigin::HttpCluster as i32,
                    operation_name: OPERATION.into(),
                    route_registry_version: u32::from(
                        nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION,
                    ),
                    accepted_async: false,
                }),
                principal_id: ids.principal.as_bytes().to_vec(),
                credential_id: ids.credential.as_bytes().to_vec(),
                access_key_id: ids.access_key_id.to_owned(),
            },
        )),
    });
    event
}

/// `metadata.tenant_user.s3_credential.create` (module docs), over `deps`, the kernel clock reading `clock`, this
/// process's audit `boot_epoch` and the credential ring's `sealer` (`None`: no `Active` member is held).
pub(crate) fn answer<D: SessionResolveDeps>(
    deps: &D,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
    boot_epoch: Option<u32>,
    sealer: Option<&dyn SecretSealer>,
) -> DispatchResponse {
    let input = match add_input(request) {
        Ok(i) => i,
        Err(code) => return problem(code, id),
    };
    // SEAM-14 INV-AUZ-42: (nv-stx7's Q3) no Active sealing member, nothing is minted or written
    let Some(sealer) = sealer else {
        tracing::warn!(
            "SCC tenant user credential add: no s3-credential-seal Active member is held; refused before any mint"
        );
        return problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, id);
    };
    // SEAM-14 INV-AUZ-22: the relayed caller is read once; this one value is the read grant's subject, the evaluated
    // principal (so the sealed allow's and the grant's actor), the idempotency actor and the audit event's actor
    let principal = input.caller.principal;
    let Some(cluster) = deps.cluster() else {
        return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
    };
    let Some(boot_epoch) = boot_epoch.filter(|b| *b >= 1) else {
        return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
    };
    let Some(generation) = nv_stx_types::generation::PrincipalStateGeneration::new(
        input.caller.principal_state_generation,
    ) else {
        return problem(err::ERR_MALFORMED_MESSAGE, id);
    };
    let Ok(action) = nv_stx_auth::catalogue::ACTION_TENANTS_USERS_S3_CREDENTIALS_CREATE
        .parse::<nv_stx_types::action::ActionId>()
    else {
        return problem(err::ERR_INTERNAL, id);
    };
    let (deadline, created_at_ms) = match time_of(request.deadline_unix_ms, clock) {
        Ok(t) => t,
        Err(code) => return problem(code, id),
    };
    let live = match deps.live() {
        Ok(l) => l,
        Err(code) => return problem(code, id),
    };
    // SEAM-14 INV-AUZ-22: (nv-stx7's Q4, authorization first) storage evaluates the add itself, before the user is
    // looked up, on the rows it reads under a grant the kernel mints for CP-023's dispatch only
    let read_grant = match nv_stx_kernel::authority::mint_tenant_user_authz_read_grant(
        &live,
        deps.local(),
        origin_ref(origin),
        principal,
        deadline,
    ) {
        Ok(g) => g,
        Err(nv_stx_types::DomainError::ScopeMismatch) => {
            return problem(err::ERR_CONCEALED_NOT_FOUND, id);
        }
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC tenant user credential add: evaluate read grant refused");
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        }
    };
    let read_scope = MetadataScope::for_role_binding_read(read_grant);
    let facts = match deps.block_on(read_system_authz(deps.authority(), &read_scope, principal)) {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC tenant user credential add: the System bindings were not read");
            // quorum loss keeps its own code (SEAM-14 §6); everything else is the dependency's
            let code = if e.code() == nv_stx_errors::md::MD_QUORUM_UNAVAILABLE {
                e.code()
            } else {
                auz::AUZ_DEPENDENCY_UNAVAILABLE
            };
            return problem(code, id);
        }
    };
    let rq = nv_stx_auth::authz_evaluate::SystemEvaluateRequest {
        request_id: *id,
        principal,
        principal_state_generation: generation,
        action,
        cluster,
    };
    // SEAM-14 OD-AUZ-05: only storage's qualified trusted time decides a time-limited binding
    let now = deps
        .time()
        .filter(|t| t.quality == nv_stx_auth::cluster_session::wire::QUALITY_QUALIFIED);
    let allow = match crate::scc_session::evaluate_system::decide_write(&rq, &facts, now.as_ref()) {
        Ok(a) => a,
        Err(answer) => {
            let code = super::limits::super_admin_answer(answer)
                .err()
                // decide_write never refuses with an allow
                .unwrap_or(auz::AUZ_DENIED);
            tracing::info!(code = %code, "SCC tenant user credential add: not allowed");
            return problem(code, id);
        }
    };
    // SEAM-02 INV-DM-03: the credential, the CommitId and the secret, by the S3 create's one draw; the user is given
    let material = match crate::exec::serve::mint_credential_material(created_at_ms, input.user) {
        Ok(m) => m,
        Err(crate::exec::serve::MaterialRefused::TimeUntrusted) => {
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        }
        Err(crate::exec::serve::MaterialRefused::Internal) => {
            tracing::error!("SCC tenant user credential add: no identifier or secret drawn");
            return problem(err::ERR_INTERNAL, id);
        }
    };
    let commit = material.commit_id;
    let grant = match nv_stx_kernel::authority::mint_tenant_user_s3_credential_grant(
        &live,
        deps.local(),
        origin_ref(origin),
        allow,
        cluster,
        nv_stx_kernel::authority::TenantUserTarget {
            tenant: input.scope.tenant,
            namespace: input.scope.namespace,
            commit,
        },
        input.user,
        deadline,
    ) {
        Ok(g) => g,
        Err(nv_stx_types::DomainError::ScopeMismatch) => {
            return problem(err::ERR_CONCEALED_NOT_FOUND, id);
        }
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC tenant user credential add: add grant refused");
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        }
    };
    // (nv-stx's Q1) the grant's op is checked at its consumption: an add-credential grant for this user only
    let Ok(scope) = MetadataScope::for_tenant_user_s3_credential_create(grant) else {
        tracing::error!("SCC tenant user credential add: the grant is not an add-credential grant");
        return problem(err::ERR_INTERNAL, id);
    };
    // AuditEventId (0x00A3) and OutboxEventId are the storage kernel's to mint (SEAM-02)
    let mut entropy = crate::exec::entropy::OsEntropy::new();
    let ids = (
        nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::AuditEventKind>(
            &mut entropy,
        ),
        nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::OutboxEventKind>(
            &mut entropy,
        ),
    );
    let (Ok(audit_event), Ok(outbox_event_id)) = ids else {
        tracing::error!("SCC tenant user credential add: no AuditEventId or OutboxEventId drawn");
        return problem(err::ERR_INTERNAL, id);
    };
    let occurred_unix_ns = crate::exec::audit_s1::wall_ns();
    let idem = ProfileIdempotency {
        actor: principal,
        key_fingerprint: input.caller.fingerprint,
        binding_digest: input.caller.digest,
        operation: OPERATION.into(),
        committed_unix_ms: occurred_unix_ns.div_euclid(1_000_000).max(1),
        principal_state_generation: input.caller.principal_state_generation,
    };
    let event = TenantUserEvent {
        event_id: *audit_event.as_bytes(),
        outbox_event_id,
        commit,
        node: *deps.local().issuer.node.as_bytes(),
        boot_epoch,
        scope: input.scope,
        actor: *principal.as_bytes(),
        request_id: *id,
        occurred_unix_ns,
        idempotency_digest: input.caller.actor_key_digest,
    };
    let req = material.request(&scope);
    let result = deps.block_on(add_tenant_user_credential(
        deps.authority(),
        sealer,
        &req,
        &idem,
        move |ids| {
            let e = credential_event(&event, ids);
            event.draft_of(&e)
        },
    ));
    added_answer(result, input.scope, &material.secret, id, commit)
}

/// The 201 body (module docs, "Answer"). Its `Debug` is never derived: it holds the secret's text.
#[derive(serde::Serialize)]
struct AddedBody<'a> {
    credential_id: String,
    access_key_id: &'a str,
    secret: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_status: Option<&'static str>,
}

/// The dispatch answer to CP-019's add result: the secret (its text form) only when this request committed.
fn added_answer(
    result: Result<TenantUserCreated, nv_stx_errors::NvStxError>,
    scope: NamespaceScope,
    secret: &[u8; nv_stx_auth::s3cred::SECRET_LEN],
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    match result {
        Ok(c) => {
            // SEAM-07 INV-S3-39: neither the secret nor the access key ID is logged
            tracing::info!(
                replayed = c.replayed,
                audit.partition = c.audit.partition,
                audit.commit_order = c.audit.commit_order,
                "SCC tenant user credential add: committed with its T1 audit row"
            );
            let text = nv_stx_auth::s3cred::secret_text(secret);
            // SEAM-14 INV-AUZ-42: a replay never carries a secret (none is stored for it)
            let secret_text = if c.replayed {
                None
            } else {
                core::str::from_utf8(&*text).ok()
            };
            let body = AddedBody {
                credential_id: c.credential.to_text(),
                access_key_id: &c.access_key_id,
                secret: secret_text,
                secret_status: c.replayed.then_some("already_delivered"),
            };
            let Ok(bytes) = serde_json::to_vec(&body) else {
                tracing::error!("SCC tenant user credential add: the answer does not encode");
                return problem(err::ERR_INTERNAL, id);
            };
            DispatchResponse {
                status: 201,
                body: bytes,
                etag_revision: None,
                audit_ref: AuditRef {
                    stream: Some(profile_stream(scope)),
                    event_id: c.audit_event_id.to_vec(),
                    position: Some(Position::Outbox(OutboxPosition {
                        partition: u32::from(c.audit.partition),
                        commit_order: c.audit.commit_order,
                    })),
                }
                .encode_to_vec(),
            }
        }
        // SEAM-20 INV-ERR-13: an unknown outcome carries the commit identity to reconcile by
        Err(e) if e.code() == nv_stx_errors::md::MD_AMBIGUOUS_COMMIT => {
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: commit.to_text(),
            };
            dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
                .unwrap_or_else(|| problem(err::ERR_INTERNAL, id))
        }
        Err(e) => {
            // the code only: the error never carries the request's secret or access key ID
            tracing::info!(code = %e.code(), "SCC tenant user credential add refused by CP-019");
            problem(e.code(), id)
        }
    }
}
