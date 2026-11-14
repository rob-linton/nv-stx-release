//! S4.18 B3a: storage's answer to an admitted `metadata.backup_policy.get` (host method 0x0101), the one inner read
//! CP-005's `namespaces.backup_policies.verify` makes before its repository reads (nv-stx's CP-005 verify-ids ruling
//! (A), 15 November 2026; SEAM-08 co-owner). The agent relays it only inside an open verify dispatch.
//!
//! In this order, each refusal before anything after it is read:
//! 1. **Request.** `target_chain` is exactly `[tenant, namespace]`; field 4 is a SEAM-02 `PrincipalContext` and field 14
//!    is not 0; the body is `{"policy_id"}` with unknown fields refused and a `BackupPolicyId` text. Else
//!    `ERR_MALFORMED_MESSAGE`. A principal not at cluster authority is the concealed not-found (it is no tenant's root).
//! 2. **This instance's admission** as verified now (`ERR_DEPENDENCY_UNAVAILABLE` when refused), then the dispatch's
//!    deadline on the kernel clock ([`super::deadline_of`]).
//! 3. **One CP-019 snapshot** (`nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::read_backup_policy`): the
//!    namespace stand-in, the #2308 owner check, the BackupPolicy row under this namespace's key and the cp-005 E-11
//!    Destination it names. Read-only (ruling condition 1). A missing policy, another namespace's, a non-owner and a
//!    stale session are one concealed `ERR_CONCEALED_NOT_FOUND`, the same code and body (condition 2). A store failure
//!    is `AUZ_DEPENDENCY_UNAVAILABLE`, quorum loss `MD_QUORUM_UNAVAILABLE`; never not-found or empty.
//! 4. **Answer.** `200` with exactly `{"dest_id", "repository_id", "destination": {"kind", "bucket", "prefix"}}`: the
//!    IDs and the public profile, decoded here from the Destination's SEAM-24 profile bytes ([`PUBLIC_FIELDS`]). No
//!    credential, account, endpoint, egress grant or key material is ever named (condition 1). No ETag, no audit
//!    reference: nothing is written.
//!
//! The IDs answered are never trusted later: storage's `repository.get` re-reads a live policy naming them at its own
//! snapshot (condition 4).

use nv_stx_backup::destination::DestinationKind;
use nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::{
    PolicyAsk, PolicyView, read_backup_policy,
};
use nv_stx_cp_019_tikv_metadata::lb_adapter::{GuardStandIns, PolicyStateStore};
use nv_stx_errors::{ErrorCode, auz, err, md};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::id::BackupPolicyId;
use nv_stx_types::principal::AuthorityScope;

use super::{ProductHandler, chain_scope, deadline_of};

/// The forwarding provider admitted to name it.
pub(crate) const CP_005: &str = super::backup_policy::CP_005;

/// The answer's members, and the destination's, in this order; nothing else is ever rendered (ruling condition 1).
pub(crate) const PUBLIC_FIELDS: [&str; 3] = ["dest_id", "repository_id", "destination"];
/// The `destination` member's members.
pub(crate) const PUBLIC_DESTINATION_FIELDS: [&str; 3] = ["kind", "bucket", "prefix"];
/// The one destination kind v1 stores.
const KIND_LOOPBACK: &str = "development_loopback";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GetBody {
    policy_id: String,
}

/// `request`'s [`PolicyAsk`] (module docs step 1); `Ok(None)` for a principal outside cluster authority (concealed).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`.
fn get_input(request: &DispatchRequest) -> Result<Option<PolicyAsk>, ErrorCode> {
    let bad = err::ERR_MALFORMED_MESSAGE;
    let scope = chain_scope(&request.target_chain).ok_or(bad)?;
    let principal = request
        .principal
        .as_ref()
        .and_then(dispatch::PrincipalContext::to_domain)
        .ok_or(bad)?;
    // SEAM-14 INV-AUZ-62: without the session's generation the owner check cannot run
    if request.principal_state_generation == 0 {
        return Err(bad);
    }
    let body: GetBody = serde_json::from_slice(&request.body).map_err(|_| bad)?;
    let policy = BackupPolicyId::parse_text(&body.policy_id).map_err(|_| bad)?;
    // SEAM-14 INV-AUZ-13: a node-authority principal is no tenant's root; the same answer as a non-owner
    if !matches!(principal.authority, AuthorityScope::Cluster(_)) {
        return Ok(None);
    }
    Ok(Some(PolicyAsk {
        scope,
        principal: principal.principal,
        principal_state_generation: request.principal_state_generation,
        policy,
    }))
}

/// The inputs of [`serve`] beside the request.
pub(super) struct Deps<'a, S, G> {
    pub(super) store: &'a S,
    pub(super) stand_ins: &'a G,
    /// Whether this instance's admission verifies now.
    pub(super) admitted: bool,
}

/// The CP-019 failure as this operation answers it (R3).
fn store_code(e: &nv_stx_errors::NvStxError) -> ErrorCode {
    let c = e.code();
    if c == md::MD_QUORUM_UNAVAILABLE || c == auz::AUZ_DEPENDENCY_UNAVAILABLE {
        return c;
    }
    tracing::warn!(code = %c, "SCC backup-policy get: the policy did not read; refused");
    auz::AUZ_DEPENDENCY_UNAVAILABLE
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The answer's body for `v` (module docs step 4).
///
/// # Errors
/// `ERR_INTERNAL` for profile bytes that do not decode, or a kind v1 never stores.
fn public_body(v: &PolicyView) -> Result<Vec<u8>, ErrorCode> {
    let profile =
        nv_stx_backup::destination_codec::decode(&v.destination.backup_profile).map_err(|_| {
            tracing::error!("SCC backup-policy get: the Destination's profile does not decode");
            err::ERR_INTERNAL
        })?;
    if profile.kind != DestinationKind::DevelopmentLoopback {
        tracing::error!("SCC backup-policy get: a Destination kind v1 never stores");
        return Err(err::ERR_INTERNAL);
    }
    // SEAM-24 INV-BAK-10: the IDs and the public profile only; no credential, account, endpoint, grant or key
    let body = serde_json::json!({
        "dest_id": hex(&v.dest_id),
        "repository_id": v.repository.to_text(),
        "destination": {
            "kind": KIND_LOOPBACK,
            "bucket": profile.bucket.as_str(),
            "prefix": profile.prefix,
        },
    });
    Ok(body.to_string().into_bytes())
}

/// The whole get for `request` (module docs), with the kernel clock `clock`: the answer's body or the code to answer.
///
/// # Errors
/// The registered code to answer.
pub(super) async fn serve<S: PolicyStateStore, G: GuardStandIns>(
    deps: &Deps<'_, S, G>,
    request: &DispatchRequest,
    clock: std::io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> Result<Vec<u8>, ErrorCode> {
    let ask = get_input(request)?;
    // SEAM-13 INV-ID-09: an instance whose admission does not verify now answers nothing
    if !deps.admitted {
        tracing::warn!("SCC backup-policy get: this instance's admission does not verify; refused");
        return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
    }
    deadline_of(request.deadline_unix_ms, clock)?;
    let Some(ask) = ask else {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    };
    let view = read_backup_policy(deps.store, deps.stand_ins, &ask)
        .await
        .map_err(|e| store_code(&e))?;
    // SEAM-20 INV-ERR-06: missing, another namespace's and not the owner's are one answer, byte for byte
    let Some(view) = view else {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    };
    public_body(&view)
}

/// The dispatch answer: `200` with the body, or the problem document of the code.
pub(super) fn answer(result: Result<Vec<u8>, ErrorCode>, id: &[u8; 16]) -> DispatchResponse {
    match result {
        Ok(body) => DispatchResponse {
            status: 200,
            body,
            etag_revision: None,
            audit_ref: Vec::new(),
        },
        Err(code) => {
            tracing::info!(code = %code, "SCC backup-policy get refused");
            dispatch::problem_response(code, id)
                .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
                .unwrap_or(DispatchResponse {
                    status: 500,
                    body: Vec::new(),
                    etag_revision: None,
                    audit_ref: Vec::new(),
                })
        }
    }
}

impl ProductHandler {
    /// (S4.18 B3a) The admitted `metadata.backup_policy.get` (module docs).
    pub(super) fn backup_policy_get(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let deps = Deps {
            store: &self.authority,
            stand_ins: &self.stand_ins,
            admitted: self.own.admitted_now().is_ok(),
        };
        answer(
            self.rt
                .block_on(serve(&deps, request, nv_stx_kernel_clock::read())),
            id,
        )
    }
}

#[cfg(test)]
mod tests;
