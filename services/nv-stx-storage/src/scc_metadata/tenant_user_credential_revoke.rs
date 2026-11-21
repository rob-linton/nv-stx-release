//! S3.6 slice 4: CP-019's answer to CP-023's forwarded
//! `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials/{credential_id}/revoke`,
//! `metadata.tenant_user.s3_credential.revoke`, behind the supervisor-channel checks and allowlist of every metadata
//! dispatch ([`super::allowed`]: CP-023 under 0x0101 only). It revokes one S3 credential of a tenant user in one
//! namespace of the path's tenant (SEAM-03 owner nv-stx's rulings 14a Q1-Q4 and 14d A1/B1, SEAM-14 owner nv-stx7's
//! rulings 14b Q1-Q6 with Q1 as amended, 20 November 2026). Shaped as [`super::tenant_user_credential`]'s add:
//!
//! - **Input**, checked before anything is granted, read or written: `target_chain` exactly `[Tenant(t)]`; the body the
//!   namespace's 16 bytes, the user's 16 bytes, then the credential's 16 bytes (CP-023 parsed all three, the user and
//!   the credential from the path); fields 4, 9 and 14 (`ERR_MALFORMED_MESSAGE` without them, or for any other body).
//!   No sealer is needed: nothing is minted but the CommitId.
//! - **Evaluation first**, as the add's: storage runs the System decision of `mgmt:tenants.users.s3_credentials.revoke`
//!   for the dispatch's principal on the rows it reads under the same CP-023-only read grant, and seals its `ALLOW` as
//!   `SystemWriteAllow`. Only `system.super-admin` holds the action (nv-stx7's Q2, R3). An unauthorized caller is
//!   `AUZ_DENIED` whether or not the credential exists, never told which.
//! - **Write.** The kernel's `mint_tenant_user_s3_credential_revoke_grant` consumes the allow into a one-use grant whose
//!   op names the user and the credential (nv-stx's 14a Q1), checked at consumption by its scope
//!   ([`MetadataScope::for_tenant_user_s3_credential_revoke`]). CP-019's `revoke_tenant_user_credential` re-reads the
//!   actor's `0x04` and the binding's `0x06`, answers a replay from the actor's `0x0B` under this route's own digest
//!   (namespace, user and credential), checks the namespace, then point-reads, locked, the credential's `0x45`, the
//!   `0x08` it names and the user's mirror (absent, another user's, another namespace's, not an Active member or homed
//!   outside the tenant: concealed, nothing written). Decided at commit from the locked read: an `Active`, `Expired` or
//!   `Disabled` credential moves to `Revoked` (its `0x08` at the next generation, its `0x45` re-put unchanged, R18); one
//!   already `Revoked` writes no credential row. Either way one `auz.s3_credential.revoked` T1 outbox row (0x00010009,
//!   A1, the namespace's stream; `already_revoked` true in the second case) and the actor's `0x0B` record commit in the
//!   same transaction.
//! - **Answer.** 200 `{credential_id, access_key_id, state: "revoked"}` with the T1 `AuditRef`, the same shape for a
//!   credential already revoked (its `already_revoked` event's reference). A replay under the same key answers the
//!   first revoke's body and reference, emitting nothing. `MD_AMBIGUOUS_COMMIT` carries the CommitId to reconcile by.
//!   New SigV4 requests with the key are refused within the lb grant cache's 5 s bound (SEAM-14 §3.18, nv-stx7's Q4).

use std::io;

use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
use nv_stx_cp_019_tikv_metadata::principal_admin::{
    CreatedIds, RevokeCredentialRequest, TenantUserCredentialRevoked, revoke_tenant_user_credential,
};
use nv_stx_cp_019_tikv_metadata::system_authz::read_system_authz;
use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{CredentialId, NamespaceId, PrincipalId, TenantId};
use prost::Message as _;

use super::ingress_groups::{origin_ref, problem};
use super::tenant_user::{TenantUserEvent, time_of};
use super::{Caller, caller_of, profile_stream};
use crate::scc_session::SessionResolveDeps;

/// The revoke of one S3 credential of a tenant user (S3.6 slice 4).
pub(crate) const OP_TENANT_USER_CREDENTIAL_REVOKE: &str =
    "metadata.tenant_user.s3_credential.revoke";

/// The route's registry operation (SEAM-17), recorded in the idempotency record and the audit details.
const OPERATION: &str = "tenants.users.s3_credentials.revoke";
/// The route's registry `audit_code` (SEAM-17; the event's `action`).
pub(crate) const ACTION: u32 = 148;

/// A revoke's request, checked before anything is granted, read or written (module docs, "Input").
#[derive(Debug)]
struct RevokeInput {
    scope: NamespaceScope,
    user: PrincipalId,
    credential: CredentialId,
    caller: Caller,
}

/// `request`'s [`RevokeInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for a target chain other than `[Tenant]`, a body other than a non-zero 16-byte
/// `NamespaceId`, `PrincipalId` and `CredentialId` in that order, or an absent or malformed field 4, 9 or 14.
fn revoke_input(request: &DispatchRequest) -> Result<RevokeInput, ErrorCode> {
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
    if request.body.len() != 48 {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let id16 = |at: usize| {
        request
            .body
            .get(at..at + 16)
            .and_then(|b| <[u8; 16]>::try_from(b).ok())
    };
    let namespace = id16(0)
        .and_then(|b| NamespaceId::from_bytes(b).ok())
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let user = id16(16)
        .and_then(|b| PrincipalId::from_bytes(b).ok())
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let credential = id16(32)
        .and_then(|b| CredentialId::from_bytes(b).ok())
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    // fields 4, 9 and 14 (SEAM-17 §3.2.1): without them nothing is attributable, replayable or evaluated
    let caller = caller_of(request).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    Ok(RevokeInput {
        scope: NamespaceScope { tenant, namespace },
        user,
        credential,
        caller,
    })
}

/// The revoke's `auz.s3_credential.revoked` event (kind 0x00010009, T1, the namespace's stream, outbox partition 0):
/// the create's envelope ([`TenantUserEvent`]) with this route's kind, action and details; `already_revoked` for a
/// credential the locked read found `Revoked` (nv-stx7's amended Q1).
fn revoked_event(
    base: &TenantUserEvent,
    ids: &CreatedIds<'_>,
    already_revoked: bool,
) -> nv_stx_telemetry::audit::proto::AuditEvent {
    use nv_stx_telemetry::audit::proto::{self, audit_details::Details};
    let mut event = base.event(ids);
    event.kind_code = nv_stx_telemetry::audit::kinds::AUZ_S3_CREDENTIAL_REVOKED;
    event.action = ACTION;
    event.details = Some(proto::AuditDetails {
        // SEAM-14 INV-AUZ-42: the IDs and the access key ID only; never the secret, its hash or the sealed blob
        details: Some(Details::AuzS3CredentialRevoked(
            proto::AuzS3CredentialRevoked {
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
                already_revoked,
            },
        )),
    });
    event
}

/// `metadata.tenant_user.s3_credential.revoke` (module docs), over `deps`, the kernel clock reading `clock` and this
/// process's audit `boot_epoch`.
pub(crate) fn answer<D: SessionResolveDeps>(
    deps: &D,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
    boot_epoch: Option<u32>,
) -> DispatchResponse {
    let input = match revoke_input(request) {
        Ok(i) => i,
        Err(code) => return problem(code, id),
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
    let Ok(action) = nv_stx_auth::catalogue::ACTION_TENANTS_USERS_S3_CREDENTIALS_REVOKE
        .parse::<nv_stx_types::action::ActionId>()
    else {
        return problem(err::ERR_INTERNAL, id);
    };
    let (deadline, _) = match time_of(request.deadline_unix_ms, clock) {
        Ok(t) => t,
        Err(code) => return problem(code, id),
    };
    let live = match deps.live() {
        Ok(l) => l,
        Err(code) => return problem(code, id),
    };
    // SEAM-14 INV-AUZ-22: (nv-stx7's Q3, authorization first) storage evaluates the revoke itself, before the
    // credential is looked up, on the rows it reads under a grant the kernel mints for CP-023's dispatch only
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
            tracing::warn!(refusal = ?e, "SCC tenant user credential revoke: evaluate read grant refused");
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        }
    };
    let read_scope = MetadataScope::for_role_binding_read(read_grant);
    let facts = match deps.block_on(read_system_authz(deps.authority(), &read_scope, principal)) {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC tenant user credential revoke: the System bindings were not read");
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
            tracing::info!(code = %code, "SCC tenant user credential revoke: not allowed");
            return problem(code, id);
        }
    };
    // SEAM-02 INV-DM-03: the commit's reconcile identity, kernel-issued and random (nothing else is minted)
    let mut entropy = crate::exec::entropy::OsEntropy::new();
    let Ok(commit) = nv_stx_kernel::ids::mint::<
        nv_stx_kernel::ids::Storage,
        nv_stx_types::id::CommitKind,
    >(&mut entropy) else {
        tracing::error!("SCC tenant user credential revoke: no CommitId drawn");
        return problem(err::ERR_INTERNAL, id);
    };
    let grant = match nv_stx_kernel::authority::mint_tenant_user_s3_credential_revoke_grant(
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
        input.credential,
        deadline,
    ) {
        Ok(g) => g,
        Err(nv_stx_types::DomainError::ScopeMismatch) => {
            return problem(err::ERR_CONCEALED_NOT_FOUND, id);
        }
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC tenant user credential revoke: revoke grant refused");
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        }
    };
    // (nv-stx's 14a Q1) the grant's op is checked at its consumption: a revoke grant for this user and credential only
    let Ok(scope) = MetadataScope::for_tenant_user_s3_credential_revoke(grant) else {
        tracing::error!("SCC tenant user credential revoke: the grant is not a revoke grant");
        return problem(err::ERR_INTERNAL, id);
    };
    // AuditEventId (0x00A3) and OutboxEventId are the storage kernel's to mint (SEAM-02)
    let ids = (
        nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::AuditEventKind>(
            &mut entropy,
        ),
        nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::OutboxEventKind>(
            &mut entropy,
        ),
    );
    let (Ok(audit_event), Ok(outbox_event_id)) = ids else {
        tracing::error!(
            "SCC tenant user credential revoke: no AuditEventId or OutboxEventId drawn"
        );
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
    let req = RevokeCredentialRequest {
        scope: &scope,
        principal: input.user,
        credential: input.credential,
        commit_id: commit,
    };
    let result = deps.block_on(revoke_tenant_user_credential(
        deps.authority(),
        &req,
        &idem,
        move |ids, already_revoked| {
            let e = revoked_event(&event, ids, already_revoked);
            event.draft_of(&e)
        },
    ));
    revoked_answer(result, input.scope, id, commit)
}

/// The 200 body (module docs, "Answer").
#[derive(serde::Serialize)]
struct RevokedBody<'a> {
    credential_id: String,
    access_key_id: &'a str,
    state: &'static str,
}

/// The dispatch answer to CP-019's revoke result.
fn revoked_answer(
    result: Result<TenantUserCredentialRevoked, nv_stx_errors::NvStxError>,
    scope: NamespaceScope,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    match result {
        Ok(c) => {
            let (at, event_id) = c.audit;
            // SEAM-07 INV-S3-39: the access key ID is not logged
            tracing::info!(
                replayed = c.replayed,
                audit.partition = at.partition,
                audit.commit_order = at.commit_order,
                "SCC tenant user credential revoke: committed with its T1 audit row"
            );
            let body = RevokedBody {
                credential_id: c.credential.to_text(),
                access_key_id: &c.access_key_id,
                state: "revoked",
            };
            let Ok(bytes) = serde_json::to_vec(&body) else {
                tracing::error!("SCC tenant user credential revoke: the answer does not encode");
                return problem(err::ERR_INTERNAL, id);
            };
            DispatchResponse {
                status: 200,
                body: bytes,
                etag_revision: None,
                audit_ref: AuditRef {
                    stream: Some(profile_stream(scope)),
                    event_id: event_id.to_vec(),
                    position: Some(Position::Outbox(OutboxPosition {
                        partition: u32::from(at.partition),
                        commit_order: at.commit_order,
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
            tracing::info!(code = %e.code(), "SCC tenant user credential revoke refused by CP-019");
            problem(e.code(), id)
        }
    }
}
