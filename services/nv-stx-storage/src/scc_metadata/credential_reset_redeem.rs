//! S4.10 P2 (c): storage's answer to the agent's `internal.auz.credential_reset_redeem`, the store half of the pre-auth
//! `POST /v1/auth/credential-resets/redeem` (SEAM-14 §3.4 "Administrative reset", `ChangeProof::Reset`; nv-stx7's
//! design adopted by the XO, 23 November 2026). Host origin only ([`crate::scc_session::allowed`]).
//!
//! - **Request.** The token's locator (tenant, principal, credential: it names the row, it grants nothing), the SHA-256
//!   of the token's secret half and the new Argon2id verifier the agent computed under its throttle and hash permit
//!   (`issue_wire::decode_redeem_request`; anything else is `ERR_MALFORMED_MESSAGE`). Never the token or the password.
//! - **Time and IDs** (nv-stx7's L3). Storage's qualified trusted time (`lower_ms`) decides expiry; without it the redeem
//!   is `AUZ_TIME_UNTRUSTED` before any grant. The CommitId and the AuditEventId are the kernel's draw; no wall clock
//!   decides anything (the event's `occurred_unix_ns` is the spool's stamp, as the issue's).
//! - **Authority.** The kernel mints a [`nv_stx_types::context::CredentialResetRedeemGrant`] for this admitted instance
//!   only; its scope ([`MetadataScope::for_credential_reset`], purpose 61, never the issue's 62) names the locator's
//!   tenant and principal. CP-019's [`redeem`] then checks the row: Outstanding, unexpired, this target and tenant, the
//!   hash in constant time; sets the verifier (a first credential's `0x25` and `0x05`, or the next generation of the
//!   existing one with the principal's state generation advanced, so its sessions end: nv-stx7's M1), consumes the
//!   reset and appends `auz.credential_reset.redeemed` to the System T2 stream, all in one transaction.
//! - **Answer.** 200 with `[1] ‖ generation` (redeemed) or `[0]` (refused: one body for an unknown, expired, used,
//!   superseded or other principal's token, and a conflict). A store failure is `AUZ_DEPENDENCY_UNAVAILABLE`.
//! - **Logs.** Never the token, its hash, the verifier or the locator: a refusal logs nothing that names the row.

use nv_stx_auth::cluster_session::issue_wire;
use nv_stx_cp_019_tikv_metadata::credential_reset::{Redeem, RedeemAudit, RedeemRequest, redeem};
use nv_stx_errors::{auz, err};
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::id::{CredentialId, PrincipalId, TenantId};

use super::tenant_create::{problem, system_t2_stream};
use super::{ProductHandler, boot_epoch_of};

/// The agent's host-internal operation (`crate::scc_session::SERVED`).
pub(crate) const OP_CREDENTIAL_RESET_REDEEM: &str = "internal.auz.credential_reset_redeem";
/// The route's registry `audit_code` (the T2 event's `action`; SEAM-17 operation `auth.credential_resets.redeem`).
pub(super) const ACTION: u32 = 174;

/// Everything of the redeem's `auz.credential_reset.redeemed` event but what only the transaction knows (kind
/// `0x0001000C`, T2 in the System administrative stream, no details member).
pub(super) struct RedeemEvent {
    pub(super) event_id: [u8; 16],
    pub(super) node: [u8; 16],
    pub(super) boot_epoch: u32,
    pub(super) request_id: [u8; 16],
    pub(super) occurred_unix_ns: i64,
}

impl RedeemEvent {
    /// The unencoded event of the redeem `a`: actor the target (the token's holder proved to be it), target the
    /// credential in its tenant's scope; no details, never the token, its hash or the verifier.
    pub(super) fn event(&self, a: &RedeemAudit) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_outcome::Outcome, audit_source::Source,
            mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::AUZ_CREDENTIAL_RESET_REDEEMED,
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
                    principal_id: a.target.as_bytes().to_vec(),
                    ..Default::default()
                })),
            }),
            target: Some(proto::AuditTarget {
                scope: Some(proto::TelemetryScope {
                    kind: proto::ScopeKind::Tenant as i32,
                    tenant_id: a.tenant.as_bytes().to_vec(),
                    ..Default::default()
                }),
                resource_kind: "credential".into(),
                resource_id: a.credential.as_bytes().to_vec(),
            }),
            action: ACTION,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
            }),
            request_id: self.request_id.to_vec(),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            ..Default::default()
        }
    }

    /// The T2 draft carrying the encoded event of `a`, and its ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event: nothing commits without its audit event.
    pub(super) fn draft(
        self,
        a: &RedeemAudit,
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
                "SCC credential reset redeem: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((
            nv_stx_cp_019_tikv_metadata::audit_t2::AdminAuditDraft::new(data),
            self.event_id,
        ))
    }
}

/// The dispatch answer to CP-019's `result` (module docs, "Answer").
pub(super) fn redeem_answer(
    result: Result<Redeem, nv_stx_errors::NvStxError>,
    id: &[u8; 16],
) -> DispatchResponse {
    let body = match result {
        Ok(Redeem::Redeemed { generation, .. }) => {
            tracing::info!("SCC credential reset redeem: committed with its T2 audit event");
            Some(generation)
        }
        // SEAM-14 INV-AUZ-41: a refusal and a lost race are one answer, naming nothing of the row
        Ok(Redeem::Refused | Redeem::Conflict) => None,
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC credential reset redeem: the store did not redeem");
            return problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, id);
        }
    };
    DispatchResponse {
        status: 200,
        body: issue_wire::encode_redeem_result(body),
        etag_revision: None,
        audit_ref: Vec::new(),
    }
}

impl ProductHandler {
    /// `internal.auz.credential_reset_redeem` (module docs).
    pub(crate) fn credential_reset_redeem(
        &self,
        origin: &Origin,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        use crate::scc_session::SessionResolveDeps as _;
        // SEAM-14 INV-AUZ-34: the agent's own pre-auth route alone (the allowlist refused every other origin already)
        if !crate::scc_session::allowed(origin, OP_CREDENTIAL_RESET_REDEEM)
            || request.operation != OP_CREDENTIAL_RESET_REDEEM
        {
            return problem(auz::AUZ_DENIED, id);
        }
        let Ok(ask) = issue_wire::decode_redeem_request(&request.body) else {
            return problem(err::ERR_MALFORMED_MESSAGE, id);
        };
        let (Ok(tenant), Ok(target), Ok(credential)) = (
            TenantId::from_bytes(ask.locator.tenant),
            PrincipalId::from_bytes(ask.locator.principal),
            CredentialId::from_bytes(ask.locator.credential),
        ) else {
            return problem(err::ERR_MALFORMED_MESSAGE, id);
        };
        // SEAM-14 OD-AUZ-05: (nv-stx7's L3) only storage's qualified trusted time decides the expiry
        let Some(now) = self
            .time()
            .filter(|t| t.quality == nv_stx_auth::cluster_session::wire::QUALITY_QUALIFIED)
        else {
            tracing::warn!(
                "SCC credential reset redeem: no qualified trusted time; refused before any grant"
            );
            return problem(auz::AUZ_TIME_UNTRUSTED, id);
        };
        let Some(boot_epoch) = boot_epoch_of(self.boot_epoch) else {
            return problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, id);
        };
        let deadline = match crate::scc_session::deadline_of(request.deadline_unix_ms, &now) {
            Ok(d) => d,
            Err(code) => return problem(code, id),
        };
        let live = match crate::scc_session::SessionResolveDeps::live(self) {
            Ok(l) => l,
            Err(code) => return problem(code, id),
        };
        // SEAM-03 INV-MD-02: one kernel-minted redeem grant per dispatch (purpose 61), never cached
        let grant = match nv_stx_kernel::authority::mint_credential_reset_redeem_grant(
            &live,
            &self.local,
            tenant,
            target,
            deadline,
        ) {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(refusal = ?e, "SCC credential reset redeem: grant refused");
                return problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, id);
            }
        };
        // SEAM-02 INV-DM-24: (nv-stx7's L3) the CommitId and the AuditEventId are the kernel's draw
        let Some(commit) = crate::scc_issue::RevokeDeps::mint_revoke_commit(self) else {
            return problem(err::ERR_INTERNAL, id);
        };
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let Ok(audit_event) = nv_stx_kernel::ids::mint::<
            nv_stx_kernel::ids::Storage,
            nv_stx_types::id::AuditEventKind,
        >(&mut entropy) else {
            return problem(err::ERR_INTERNAL, id);
        };
        let event = RedeemEvent {
            event_id: *audit_event.as_bytes(),
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            request_id: *id,
            occurred_unix_ns: crate::exec::audit_s1::wall_ns(),
        };
        let scope = MetadataScope::for_credential_reset(grant, commit);
        let req = RedeemRequest {
            credential,
            token_hash: ask.token_hash,
            verifier: &ask.verifier,
            now_ms: now.lower_ms,
        };
        let result = self
            .rt
            .block_on(redeem(self.authority.authority(), &scope, &req, move |a| {
                event.draft(a)
            }));
        redeem_answer(result, id)
    }
}

#[cfg(test)]
mod tests;
