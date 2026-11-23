//! S4.10 P2 (b): storage's answer to CP-023's forwarded `metadata.tenant_user.credential_reset.create` (SEAM-17
//! operation `tenants.users.credential_resets.create`, `POST /v1/tenants/{tenant_id}/users/{user_id}/credential-resets`),
//! shaped as the tenant create's ([`super::tenant_create`]): the System super administrator issues one single-use,
//! expiring credential reset of a tenant user (SEAM-14 §3.4 "Administrative reset").
//!
//! - **Request.** The chain is `[Tenant(t)]`; fields 4, 9 and 14 are present ([`super::caller_of`]); there is no
//!   `If-Match`, path parameter or query; the body is the user's 16 bytes, the lifetime in seconds (u32, big-endian,
//!   1..=86400) and the login name's bytes (none: a reset of the user's existing credential). Anything else is
//!   `ERR_MALFORMED_MESSAGE`; a login name outside SEAM-14 §3.3's grammar is `MGT_FIELD_INVALID`.
//! - **Authority.** The kernel mints the [`nv_stx_types::context::CredentialResetIssueGrant`] for CP-023's dispatch on
//!   this admitted instance only, and its scope ([`MetadataScope::for_credential_reset_issue`], purpose 62, never the
//!   redeem's 61) names the tenant, the user, the drawn CommitId and the dispatch's actor. CP-019's
//!   [`issue`] locks the actor's System `0x04` and bindings, runs [`super::tenant_create::decide`] for
//!   `mgmt:tenants.users.credential_resets.create` (held by `system.super-admin` only), re-checks the grounds on the
//!   locked rows, then writes the `0x27` reset, its System T2 event and the `0x0B` record in one transaction.
//! - **Time and IDs.** The issue time is storage's qualified trusted time (`lower_ms`: the reset never outlives its
//!   lifetime); without it the issue is `AUZ_TIME_UNTRUSTED` before any grant. The realm is the one of storage's own
//!   verified bootstrap statement (none: `ERR_DEPENDENCY_UNAVAILABLE`). The CommitId and the CredentialId of a first
//!   credential are the kernel's draw ([`crate::exec::serve::mint_credential_material`], the one call site).
//! - **Token.** [`ResetSecret::draw`]: 32 bytes of the OS CSPRNG; only its SHA-256 is stored. The token text is in the
//!   201 answer only: never logged, never in the audit event (IDs, expiry and kind only) and never in a problem body.
//! - **Answer.** 201 `{"credential_id", "token", "expires_at_ms"}` with the System T2 `AuditRef`; a replay under the same
//!   key and digest answers the credential with `"token": null` and `"token_status": "already_delivered"` (no token is
//!   stored to answer again). A refusal writes nothing: an absent, foreign, system-home or inactive user is the
//!   concealed 404; a login for a user that has a credential, none for a user without one, or a taken login name is
//!   `DM_ILLEGAL_TRANSITION` (409); a commit conflict is `MD_CONFLICT`; `MD_AMBIGUOUS_COMMIT` carries the commit to
//!   reconcile by.

use nv_stx_auth::authz_evaluate::SystemEvaluateRequest;
use nv_stx_auth::local::LoginName;
use nv_stx_auth::token::{ResetLocator, ResetSecret};
use nv_stx_cp_019_tikv_metadata::credential_reset::{
    Issue, IssueAudit, IssueRefusal, IssueRequest, issue,
};
use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
use nv_stx_cp_019_tikv_metadata::system_authz::SystemAuthzFacts;
use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::id::{CommitId, CredentialId, PrincipalId, TenantId};
use prost::Message as _;

use super::ingress_groups::origin_ref;
use super::tenant_create::{decide, problem, system_t2_stream};
use super::{Caller, ProductHandler, boot_epoch_of, caller_of};

/// The inner issue CP-023 may name (storage's allowlist).
pub(crate) const OP_CREDENTIAL_RESET_ISSUE: &str = "metadata.tenant_user.credential_reset.create";
/// The route's registry operation (SEAM-17), recorded in the AdminIdempotency record and the audit details.
const OPERATION: &str = "tenants.users.credential_resets.create";
/// The route's registry `audit_code` (the T2 event's `action`).
pub(super) const ACTION: u32 = 166;
/// The longest lifetime, seconds (SEAM-14 §3.4: 24 h).
const MAX_TTL_SECONDS: u32 = 86_400;

/// An issue request, checked before anything is minted, read or written.
#[derive(Debug)]
pub(super) struct IssueInput {
    pub(super) caller: Caller,
    pub(super) tenant: TenantId,
    pub(super) user: PrincipalId,
    pub(super) ttl_ms: u64,
    /// `Some`: a first credential under this login name; `None`: a reset of the existing credential.
    pub(super) login: Option<LoginName>,
}

/// `request`'s [`IssueInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for anything outside the module docs' "Request"; `MGT_FIELD_INVALID` for a login name outside
/// the grammar.
pub(super) fn issue_input(request: &DispatchRequest) -> Result<IssueInput, ErrorCode> {
    let malformed = err::ERR_MALFORMED_MESSAGE;
    let [t] = request.target_chain.as_slice() else {
        return Err(malformed);
    };
    if t.kind != ScopeKind::Tenant as i32
        || request.if_match.is_some()
        || !request.path_params.is_empty()
        || !request.query.is_empty()
    {
        return Err(malformed);
    }
    let tenant = <[u8; 16]>::try_from(t.id.as_slice())
        .ok()
        .and_then(|b| TenantId::from_bytes(b).ok())
        .ok_or(malformed)?;
    let caller = caller_of(request).ok_or(malformed)?;
    let (user, rest) = request.body.split_at_checked(16).ok_or(malformed)?;
    let (ttl, login) = rest.split_at_checked(4).ok_or(malformed)?;
    let user = <[u8; 16]>::try_from(user)
        .ok()
        .and_then(|b| PrincipalId::from_bytes(b).ok())
        .ok_or(malformed)?;
    let ttl = <[u8; 4]>::try_from(ttl)
        .map(u32::from_be_bytes)
        .ok()
        .filter(|t| (1..=MAX_TTL_SECONDS).contains(t))
        .ok_or(malformed)?;
    let login = if login.is_empty() {
        None
    } else {
        // the canonical form only, as SEAM-14 §3.3 defines it (no folding, no trimming); never logged
        let text =
            core::str::from_utf8(login).map_err(|_| nv_stx_errors::mgt::MGT_FIELD_INVALID)?;
        Some(LoginName::new(text).map_err(|_| nv_stx_errors::mgt::MGT_FIELD_INVALID)?)
    };
    Ok(IssueInput {
        caller,
        tenant,
        user,
        ttl_ms: u64::from(ttl) * 1_000,
        login,
    })
}

/// Everything of the issue's `auz.credential_reset.issued` event but what only the transaction knows (kind
/// `0x0001000A`, T2 in the System administrative stream).
pub(super) struct ResetEvent {
    pub(super) event_id: [u8; 16],
    pub(super) node: [u8; 16],
    /// The S1 spool's boot (>= 1), this process's audit `boot_epoch`.
    pub(super) boot_epoch: u32,
    pub(super) tenant: TenantId,
    pub(super) request_id: [u8; 16],
    pub(super) occurred_unix_ns: i64,
    /// The dispatch's `actor_key_digest`, the event's `idempotency_digest` (field 15) verbatim, never the key.
    pub(super) idempotency_digest: Option<[u8; 32]>,
}

impl ResetEvent {
    /// The unencoded event of the issue `a`: actor the issuer, target the user (in its tenant's scope), details the
    /// user, the credential, the expiry and the kind; never the token, its hash or the login name.
    pub(super) fn event(&self, a: &IssueAudit) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::AUZ_CREDENTIAL_RESET_ISSUED,
            stream: Some(system_t2_stream()),
            occurred_unix_ns: self.occurred_unix_ns,
            clock: Some(proto::ClockQualityStamp {
                state: proto::ClockState::Unqualified as i32,
                uncertainty_ns: None,
                policy_generation: 0,
            }),
            source: Some(proto::AuditSource {
                source: Some(Source::Live(proto::LiveSource {
                    node_id: self.node.to_vec(),
                    service: "storage".into(),
                    boot_epoch: u64::from(self.boot_epoch),
                    console_id: Vec::new(),
                })),
            }),
            actor: Some(proto::Actor {
                actor: Some(ActorForm::Principal(proto::PrincipalActor {
                    principal_id: a.issued_by.as_bytes().to_vec(),
                    ..Default::default()
                })),
            }),
            target: Some(proto::AuditTarget {
                scope: Some(proto::TelemetryScope {
                    kind: proto::ScopeKind::Tenant as i32,
                    tenant_id: self.tenant.as_bytes().to_vec(),
                    ..Default::default()
                }),
                resource_kind: "principal".into(),
                resource_id: a.target.as_bytes().to_vec(),
            }),
            action: ACTION,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
            }),
            request_id: self.request_id.to_vec(),
            idempotency_digest: self
                .idempotency_digest
                .map_or_else(Vec::new, |d| d.to_vec()),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            details: Some(proto::AuditDetails {
                // SEAM-14 INV-AUZ-42: the IDs, the expiry and the kind only; never the token or its hash
                details: Some(Details::AuzCredentialResetIssued(
                    proto::AuzCredentialResetIssued {
                        common: Some(proto::MgtCommon {
                            origin: proto::MgtOrigin::HttpCluster as i32,
                            operation_name: OPERATION.into(),
                            route_registry_version: u32::from(
                                nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION,
                            ),
                            accepted_async: false,
                        }),
                        principal_id: a.target.as_bytes().to_vec(),
                        credential_id: a.credential.as_bytes().to_vec(),
                        expires_at_ms: a.expires_at_ms,
                        first_credential: a.first_credential,
                    },
                )),
            }),
            ..Default::default()
        }
    }

    /// The T2 draft carrying the encoded event of `a`, and its ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault): nothing commits without its audit event.
    pub(super) fn draft(
        self,
        a: &IssueAudit,
    ) -> Result<
        (
            nv_stx_cp_019_tikv_metadata::audit_t2::AdminAuditDraft,
            [u8; 16],
        ),
        nv_stx_errors::NvStxError,
    > {
        let data = nv_stx_telemetry::audit::encode(&self.event(a)).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC credential reset issue: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((
            nv_stx_cp_019_tikv_metadata::audit_t2::AdminAuditDraft::new(data),
            self.event_id,
        ))
    }
}

/// The System T2 `AuditRef` of the event at head `seq`.
fn audit_ref(event_id: [u8; 16], seq: u64) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{AuditRef, HeadPosition, audit_ref::Position};
    AuditRef {
        stream: Some(system_t2_stream()),
        event_id: event_id.to_vec(),
        position: Some(Position::Head(HeadPosition { seq })),
    }
    .encode_to_vec()
}

/// The code a refused issue answers (module docs, "Answer").
pub(super) fn refusal_code(why: IssueRefusal) -> ErrorCode {
    match why {
        // SEAM-14 INV-AUZ-17: an absent, foreign, system-home or inactive user is not told apart
        IssueRefusal::Principal => err::ERR_CONCEALED_NOT_FOUND,
        IssueRefusal::HasCredential | IssueRefusal::NoCredential | IssueRefusal::LoginTaken => {
            nv_stx_errors::dm::DM_ILLEGAL_TRANSITION
        }
        // the lifetime was checked at the input; CP-019 refusing it means no lifetime is left from now
        IssueRefusal::Lifetime => nv_stx_errors::mgt::MGT_FIELD_INVALID,
    }
}

/// The dispatch answer to CP-019's `result` for the issue of `secret` for `user` of `tenant` (module docs, "Answer").
pub(super) fn issue_answer(
    result: Result<Issue, nv_stx_errors::NvStxError>,
    secret: &ResetSecret,
    tenant: TenantId,
    user: PrincipalId,
    id: &[u8; 16],
    commit: CommitId,
) -> DispatchResponse {
    match result {
        Ok(Issue::Issued {
            credential,
            expires_at_ms,
            audit_seq,
            audit_event_id,
        }) => {
            tracing::info!(
                audit.seq = audit_seq,
                "SCC credential reset issue: the reset committed with its T2 audit event and idempotency record"
            );
            // SEAM-14 INV-AUZ-42: the token is in this body only (wiped with the secret when the answer is sent)
            let token = secret.token(&ResetLocator {
                tenant: *tenant.as_bytes(),
                principal: *user.as_bytes(),
                credential: *credential.as_bytes(),
            });
            let body = serde_json::json!({
                "credential_id": credential.to_text(),
                "token": token.as_str(),
                "expires_at_ms": expires_at_ms,
            });
            DispatchResponse {
                status: 201,
                body: body.to_string().into_bytes(),
                etag_revision: None,
                audit_ref: audit_ref(audit_event_id, audit_seq),
            }
        }
        Ok(Issue::Replayed {
            credential,
            audit_seq,
            audit_event_id,
        }) => {
            tracing::info!(
                audit.seq = audit_seq,
                "SCC credential reset issue: a replay of a committed issue; no token"
            );
            let body = replay_body(credential);
            DispatchResponse {
                status: 201,
                body,
                etag_revision: None,
                audit_ref: audit_ref(audit_event_id, audit_seq),
            }
        }
        Ok(Issue::Refused(why)) => {
            tracing::info!(refusal = ?why, "SCC credential reset issue refused by CP-019; nothing written");
            problem(refusal_code(why), id)
        }
        Ok(Issue::Conflict) => {
            tracing::info!("SCC credential reset issue: the commit conflicted; nothing committed");
            problem(nv_stx_errors::md::MD_CONFLICT, id)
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
            tracing::warn!(code = %e.code(), "SCC credential reset issue refused by CP-019");
            problem(e.code(), id)
        }
    }
}

/// A replay's body: the credential, no token (SEAM-14 INV-AUZ-42: none is stored to answer again).
fn replay_body(credential: CredentialId) -> Vec<u8> {
    serde_json::json!({
        "credential_id": credential.to_text(),
        "token": null,
        "token_status": "already_delivered",
    })
    .to_string()
    .into_bytes()
}

impl ProductHandler {
    /// `metadata.tenant_user.credential_reset.create` (module docs).
    pub(super) fn credential_reset_issue(
        &self,
        origin: &Origin,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        use crate::scc_session::SessionResolveDeps as _;
        let input = match issue_input(request) {
            Ok(i) => i,
            Err(code) => return problem(code, id),
        };
        let Some(boot_epoch) = boot_epoch_of(self.boot_epoch) else {
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        let Some(cluster) = self.cluster() else {
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        let Some(generation) = nv_stx_types::generation::PrincipalStateGeneration::new(
            input.caller.principal_state_generation,
        ) else {
            return problem(err::ERR_MALFORMED_MESSAGE, id);
        };
        let Ok(action) = nv_stx_auth::catalogue::ACTION_TENANTS_USERS_CREDENTIAL_RESETS_CREATE
            .parse::<nv_stx_types::action::ActionId>()
        else {
            return problem(err::ERR_INTERNAL, id);
        };
        // SEAM-14 OD-AUZ-05: only storage's qualified trusted time sets a reset's expiry and decides the issue
        let Some(now) = self
            .time()
            .filter(|t| t.quality == nv_stx_auth::cluster_session::wire::QUALITY_QUALIFIED)
        else {
            tracing::warn!(
                "SCC credential reset issue: no qualified trusted time; refused before any grant"
            );
            return problem(auz::AUZ_TIME_UNTRUSTED, id);
        };
        // SEAM-03 INV-MD-02: the realm of storage's own verified bootstrap statement, never the request's
        let Some(realm) = crate::scc_issue::RealmConfirmDeps::statement_digest(self)
            .and_then(|d| nv_stx_identity::bootstrap::bootstrap_realm_id(&d).ok())
        else {
            tracing::warn!("SCC credential reset issue: no verified bootstrap statement; no realm");
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        let deadline =
            match super::deadline_of(request.deadline_unix_ms, nv_stx_kernel_clock::read()) {
                Ok(d) => d,
                Err(code) => return problem(code, id),
            };
        let live = match crate::scc_session::SessionResolveDeps::live(self) {
            Ok(l) => l,
            Err(code) => return problem(code, id),
        };
        // SEAM-03 INV-MD-02: the scope comes from the kernel's grant for CP-023's dispatch on this admitted instance,
        // never the request; SEAM-14 (nv-stx7's M2) purpose 62 issues and never redeems
        let grant = match nv_stx_kernel::authority::mint_credential_reset_issue_grant(
            &live,
            &self.local,
            origin_ref(origin),
            input.tenant,
            input.user,
            deadline,
        ) {
            Ok(g) => g,
            Err(nv_stx_types::DomainError::ScopeMismatch) => {
                return problem(err::ERR_CONCEALED_NOT_FOUND, id);
            }
            Err(e) => {
                tracing::warn!(refusal = ?e, "SCC credential reset issue: grant refused");
                return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
            }
        };
        // SEAM-02 INV-DM-03: the CommitId and a first credential's ID are the kernel's draw (the one call site); the
        // material's access key and S3 secret are not used and are wiped on drop
        let material =
            match crate::exec::serve::mint_credential_material(Some(now.lower_ms), input.user) {
                Ok(m) => m,
                Err(_) => {
                    tracing::error!("SCC credential reset issue: no identifier drawn");
                    return problem(err::ERR_INTERNAL, id);
                }
            };
        let commit = material.commit_id;
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let Ok(audit_event) = nv_stx_kernel::ids::mint::<
            nv_stx_kernel::ids::Storage,
            nv_stx_types::id::AuditEventKind,
        >(&mut entropy) else {
            tracing::error!("SCC credential reset issue: no AuditEventId drawn");
            return problem(err::ERR_INTERNAL, id);
        };
        // SEAM-14 INV-AUZ-42: 32 bytes of the OS CSPRNG; only the hash goes to CP-019
        let Ok(secret) = ResetSecret::draw() else {
            tracing::error!("SCC credential reset issue: no token drawn");
            return problem(err::ERR_INTERNAL, id);
        };
        let event = ResetEvent {
            event_id: *audit_event.as_bytes(),
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            tenant: input.tenant,
            request_id: *id,
            occurred_unix_ns: crate::exec::audit_s1::wall_ns(),
            idempotency_digest: input.caller.actor_key_digest,
        };
        let md_scope =
            MetadataScope::for_credential_reset_issue(grant, commit, input.caller.principal);
        let idem = ProfileIdempotency {
            actor: input.caller.principal,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            operation: OPERATION.into(),
            committed_unix_ms: i64::try_from(now.lower_ms).unwrap_or(i64::MAX).max(1),
            principal_state_generation: input.caller.principal_state_generation,
        };
        let rq = SystemEvaluateRequest {
            request_id: *id,
            principal: input.caller.principal,
            principal_state_generation: generation,
            action,
            cluster,
        };
        let root = self.system_root();
        let req = IssueRequest {
            realm,
            fresh_credential: material.credential,
            login: input.login.as_ref(),
            token_hash: secret.hash(),
            now_ms: now.lower_ms,
            ttl_ms: input.ttl_ms,
        };
        let result = self.rt.block_on(issue(
            self.authority.authority(),
            &md_scope,
            &req,
            &idem,
            move |facts: &SystemAuthzFacts| decide(&rq, facts, Some(&now), root),
            move |a| event.draft(a),
        ));
        issue_answer(result, &secret, input.tenant, input.user, id, commit)
    }
}

#[cfg(test)]
mod tests;
