//! S1.18 cluster session verifier, step 4: storage's Authorization-role answer to the host-internal dispatch operation
//! `internal.auz.session_resolve` (SEAM-17 §3.2.1; SEAM-14 §3.7; nv-stx5's SEAM-03 ruling of 13 November 2026,
//! conditions 1-4), over the supervisor channel `scc_metadata` serves.
//!
//! - **Who.** Only the agent's own dispatches: origin `Host` (the agent's `agent.mgmt.cluster` verifier). A provider
//!   origin (CP-023 or any other) is `AUZ_DENIED` by the allowlist before any handler, so no grant is minted and nothing
//!   is read. (S4.21) `internal.auz.evaluate` is served beside it, by [`evaluate`], under the same allowlist, and
//!   (S4.21 cluster logout) `internal.auz.session_revoke` by `crate::scc_issue::answer_revoke`; every other
//!   Authorization-role operation stays `ERR_UNSUPPORTED`.
//! - **Request.** `DispatchRequest.body` is exactly the 32-byte SHA-256 of the presented access token; any other length
//!   is `ERR_MALFORMED_MESSAGE`, refused before anything else.
//! - **Time** (XO ruling TT-A1; SEAM-14 OD-AUZ-05). Storage's qualified time (the SEAM-06 T2 Evaluator the time
//!   sampler feeds, `time_sampler::TimeHandle`) is read once per dispatch, after the request checks and before
//!   anything else: no qualified time (no TimePolicy row, not yet qualifying, degraded, blocked) is
//!   `AUZ_TIME_UNTRUSTED` (503) with no grant and no read. The reading depends on storage's clock only, never on the
//!   token, the principal or the outcome (nv-stx7's condition), and rides in both answers.
//! - **Grant.** One kernel-minted `ClusterSessionReadGrant` per dispatch, after those checks: the dispatch's deadline,
//!   judged against that reading's upper bound and clamped to at most `CLUSTER_SESSION_GRANT_MAX` (5 s) away, whatever
//!   it is (the agent, which has no wall clock, sends `DEADLINE_NO_WALL_CLOCK`; no special case), and this instance's
//!   admission as it verifies now. Never cached or reused: the scope built from it is dropped with the answer.
//! - **Answer.** CP-019's `cluster_session::resolve` under that scope, converted (`to_cluster_view`) and encoded
//!   (`nv_stx_auth::cluster_session::wire`, `schemas/rpc/auz/session-resolve.v1.proto`): 200 `FOUND` with the session
//!   view, the principal's standing and the catalog's cluster, or 200 `NOT_FOUND`, one encoding for every miss at one
//!   instant, both with the reading. A store failure, no verified cluster identity, no admission feed or a refused
//!   grant is `AUZ_DEPENDENCY_UNAVAILABLE` (503), never `NOT_FOUND`, except a store read CP-019 answered with metadata
//!   quorum loss, which stays `MD_QUORUM_UNAVAILABLE` (503, SEAM-14 §6; kind `quorum_unavailable` on this internal
//!   wire, SEAM-20 OD-ERR-18); a passed deadline `ERR_DEADLINE_EXCEEDED`.
//! - **Logs.** Never the hash or any session field: a refusal logs its code only (CP-019 logs a row fault's family and
//!   reason).

use std::future::Future;
use std::time::Duration;

use nv_stx_auth::cluster_session::wire;
use nv_stx_cp_019_tikv_metadata::cluster_session::{resolve, to_cluster_view};
use nv_stx_errors::{ErrorCode, auz, err, md};
use nv_stx_kernel::authority::{LiveAuthority, LocalService};
use nv_stx_metadata::authority::{MetadataAuthority, MetadataScope};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::id::ClusterId;

/// The verifier's Authorization-role operation.
pub(crate) const OP_SESSION_RESOLVE: &str = "internal.auz.session_resolve";
/// (S1.18 issuer) The cluster login's account lookup (`crate::scc_issue`).
pub(crate) const OP_ACCOUNT_LOOKUP: &str = "internal.auz.account_lookup";
/// (S1.18 issuer) The cluster login's session issue (`crate::scc_issue`).
pub(crate) const OP_SESSION_ISSUE: &str = "internal.auz.session_issue";
/// (S1.18 wiring) The agent's start-time product realm confirm (`crate::scc_issue`).
pub(crate) const OP_REALM_CONFIRM: &str = "internal.auz.realm_confirm";
/// (S4.21) The cluster logout's session revoke (`crate::scc_issue`).
pub(crate) const OP_SESSION_REVOKE: &str = "internal.auz.session_revoke";

/// Every Authorization-role operation storage serves: host-internal, none with a RouteSpec, an OpenAPI operation or a
/// coverage-manifest entry.
const SERVED: &[&str] = &[
    OP_SESSION_RESOLVE,
    OP_ACCOUNT_LOOKUP,
    OP_SESSION_ISSUE,
    OP_REALM_CONFIRM,
    OP_EVALUATE,
    OP_SESSION_REVOKE,
    // (S4.10 P2 (c)) the pre-auth credential-reset redeem
    crate::scc_metadata::credential_reset_redeem::OP_CREDENTIAL_RESET_REDEEM,
];

/// The longest one lookup's grant lives, whatever deadline the dispatch carries: the kernel's own cap, applied here too
/// so a longer budget is never even converted.
pub(crate) const MAX_RESOLVE: Duration = nv_stx_kernel::authority::CLUSTER_SESSION_GRANT_MAX;

/// (S4.21) The namespace authorization decision storage serves beside the resolve ([`evaluate`]).
pub(crate) const OP_EVALUATE: &str = nv_stx_auth::authz_evaluate::OP_EVALUATE;

/// Whether the Authorization role serves `operation` at all (anything else is `ERR_UNSUPPORTED`).
pub(crate) fn served(operation: &str) -> bool {
    SERVED.contains(&operation)
}

/// The Authorization role's allowlist, keyed by origin and deny by default (the SEAM-17 owners' ruling, 13 November
/// 2026): the agent's own (host) dispatches may name the six served operations, (S4.21, the SEAM-17 co-owner's ruling
/// of 14 November 2026) [`OP_EVALUATE`] and (S4.21 cluster logout) [`OP_SESSION_REVOKE`] among them; no provider may
/// name anything.
// The owners' ruling: an origin attests who caused the dispatch and grants nothing; this table decides
pub(crate) fn allowed(origin: &Origin, operation: &str) -> bool {
    const HOST: &[&str] = SERVED;
    match origin {
        Origin::Host => HOST.contains(&operation),
        Origin::Provider { .. } => false,
    }
}

/// What one lookup needs from this process; the product's is `scc_metadata::ProductHandler`.
pub(crate) trait SessionResolveDeps {
    type Authority: MetadataAuthority;
    type Live: LiveAuthority;
    /// The metadata store.
    fn authority(&self) -> &Self::Authority;
    /// The verified catalog's cluster (`None`: no catalog).
    fn cluster(&self) -> Option<ClusterId>;
    /// This storage instance.
    fn local(&self) -> &LocalService;
    /// Storage's qualified time, read now (`None`: not qualified).
    fn time(&self) -> Option<wire::ServedTime>;
    /// This instance's admission as it verifies now.
    ///
    /// # Errors
    /// `AUZ_DEPENDENCY_UNAVAILABLE` when the admission is not installed. A stale feed is an alert, never an error
    /// (q122, L2b).
    fn live(&self) -> Result<Self::Live, ErrorCode>;
    /// (S4.21) Whether the verified catalog knows `scope`'s namespace as its tenant's (matched on the whole pair, as the
    /// namespace-profile grant's live view is): `false` for an unknown namespace or another tenant's.
    fn namespace_known(&self, scope: &nv_stx_types::NamespaceScope) -> bool;
    /// (S3.6 slice 1b, nv-stx5's condition) Asked only when [`Self::namespace_known`] answered `false`: whether the
    /// store's NamespaceOwnership row names `scope`'s namespace as `scope`'s tenant's, read for `subject`'s evaluate
    /// ([`evaluate::namespace_owned_by_row`]). `false` by default (no row is read) and on any failure: never an allow.
    fn namespace_owned(
        &self,
        scope: &nv_stx_types::NamespaceScope,
        subject: nv_stx_types::id::PrincipalId,
    ) -> bool {
        let _ = (scope, subject);
        false
    }
    /// (S5.8 slice 1, SEAM-14 part I) The cluster's system-home root principal as an authority record names it. (S4.2-D;
    /// nv-stx7's SEAM-14 ruling of 18 November 2026, superseding OD-AUZ-30 part I) Its implicit set is closed: the
    /// single-use first grant only (`rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`, `rbac::Grounds::ImplicitSystemRoot`), decided
    /// inside the grant's write; everything else needs an explicit binding. `None`: no record names one. The record is
    /// S4.2-D's SystemRoot `0x2D` (CP-019 `first_tenant::read_system_root`), which the product reads under the
    /// bootstrap scope of this node's verified statement (`crate::first_tenant::SystemRootCache`): no statement, no
    /// record, another statement's record or a failed read answers `None` and nobody holds the implicit grant (fail
    /// closed, never inferred from a name or a login); only a positive answer is cached. This default answers `None`.
    fn system_root(&self) -> Option<nv_stx_types::id::PrincipalId> {
        None
    }
    /// Runs `f` to completion on the process's runtime.
    fn block_on<F: Future>(&self, f: F) -> F::Output;
    /// (S4.14) The `KmsAdminAssertion` minter (storage's `svc` leaf and its KMS client); `None`: this process mints
    /// nothing, and an evaluate asking for an assertion answers `UNAVAILABLE`.
    fn kms_minter(&self) -> Option<&dyn kms_assertion::KmsMinter> {
        None
    }
    /// (S4.14) Whether this node is in development mode, from its own state (never a request field): only then may a
    /// test-clock reading stand in for qualified time when minting (R3).
    fn development(&self) -> bool {
        false
    }
}

/// The live view one grant is minted under: this instance's admission as verified for this dispatch (`None`:
/// refused). It names no namespace, endpoint or bucket: the grant reaches only the three administrative rows.
pub(crate) struct AdmissionLive {
    pub(crate) local: LocalService,
    pub(crate) admission: Option<nv_stx_types::context::AdmissionRef>,
}

impl LiveAuthority for AdmissionLive {
    fn admission(
        &self,
        service: &nv_stx_types::topology::ServiceInstanceRef,
    ) -> Option<nv_stx_types::context::AdmissionRef> {
        // SEAM-13 INV-ID-09: this dispatch's own probe, never the instance's echoed admission
        (*service == self.local.issuer)
            .then_some(self.admission)
            .flatten()
    }
    fn namespace(
        &self,
        _: &nv_stx_types::NamespaceScope,
    ) -> Option<nv_stx_kernel::authority::LiveNamespace> {
        None
    }
    fn endpoint(
        &self,
        _: &nv_stx_types::NamespaceScope,
        _: nv_stx_types::id::EndpointId,
    ) -> Option<nv_stx_types::generation::EndpointGeneration> {
        None
    }
    fn bucket(
        &self,
        _: &nv_stx_types::NamespaceScope,
        _: nv_stx_types::id::BucketId,
    ) -> Option<nv_stx_types::context::BucketContext> {
        None
    }
}

/// The dispatch's deadline as a monotonic one: `min(deadline, now + MAX_RESOLVE)`, with `now` the reading's upper bound
/// (the protective side: the least time left). Every deadline is clamped alike; `DEADLINE_NO_WALL_CLOCK` is just far.
///
/// # Errors
/// `ERR_DEADLINE_EXCEEDED` once the deadline has passed.
pub(crate) fn deadline_of(
    deadline_unix_ms: u64,
    now: &wire::ServedTime,
) -> Result<nv_stx_errors::Deadline, ErrorCode> {
    let left = deadline_unix_ms.saturating_sub(now.upper_ms);
    if left == 0 {
        return Err(err::ERR_DEADLINE_EXCEEDED);
    }
    let left = Duration::from_millis(left).min(MAX_RESOLVE);
    Ok(nv_stx_errors::Deadline::after(
        std::time::Instant::now(),
        left,
    ))
}

/// Storage's reading in the answer's form (`None` for a reading that cannot be carried: before the epoch).
pub(crate) fn served_time(
    q: &nv_stx_locks::time::QualifiedNow,
    quality: nv_stx_locks::time::TimeQuality,
) -> Option<wire::ServedTime> {
    let lower_ms = u64::try_from(q.lower().as_millis()).ok()?;
    let upper_ms = u64::try_from(q.upper().as_millis()).ok()?;
    (upper_ms != 0).then_some(wire::ServedTime {
        lower_ms,
        upper_ms,
        quality: u32::from(quality.code()),
    })
}

/// The answer to an admitted `internal.auz.session_resolve` from `origin` (module docs).
pub(crate) fn answer<D: SessionResolveDeps>(
    deps: &D,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
) -> DispatchResponse {
    match result_body(deps, origin, request) {
        Ok(body) => DispatchResponse {
            status: 200,
            body,
            etag_revision: None,
            audit_ref: Vec::new(),
        },
        Err(code) => {
            tracing::warn!(code = %code, "SCC session resolve refused");
            dispatch::problem_response(code, id).unwrap_or(DispatchResponse {
                status: 500,
                body: Vec::new(),
                etag_revision: None,
                audit_ref: Vec::new(),
            })
        }
    }
}

/// The result body, or the code to refuse with; each step reads nothing after a refusal.
fn result_body<D: SessionResolveDeps>(
    deps: &D,
    origin: &Origin,
    request: &DispatchRequest,
) -> Result<Vec<u8>, ErrorCode> {
    // SEAM-14 INV-AUZ-34: the agent's own verifier alone; `scc_metadata`'s allowlist refused every other origin
    // already, and this repeats it at the handler so no other route can reach the grant
    if !allowed(origin, &request.operation) {
        return Err(auz::AUZ_DENIED);
    }
    // the hash only, never the token text; nothing logs it
    let hash = <[u8; wire::TOKEN_HASH_LEN]>::try_from(request.body.as_slice())
        .map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    // SEAM-14 OD-AUZ-05: (XO ruling TT-A1) storage's qualified time, read once before any grant or read and whatever
    // the token: without it nothing is read, and the agent answers 503; the reading rides in either answer, so it
    // never depends on the token, the principal or the outcome (nv-stx7's condition)
    let now = deps.time().ok_or(auz::AUZ_TIME_UNTRUSTED)?;
    // fail closed: no verified cluster identity, no lookup (the session's audience could not be checked)
    let cluster = deps.cluster().ok_or(auz::AUZ_DEPENDENCY_UNAVAILABLE)?;
    let deadline = deadline_of(request.deadline_unix_ms, &now)?;
    let live = deps.live()?;
    // SEAM-03 INV-MD-02: (nv-stx5's condition 1) one kernel-minted grant per dispatch, its life the dispatch's, never
    // cached
    let grant =
        nv_stx_kernel::authority::mint_cluster_session_read_grant(&live, deps.local(), deadline)
            .map_err(|e| {
                tracing::warn!(refusal = ?e, "SCC session resolve: grant refused");
                auz::AUZ_DEPENDENCY_UNAVAILABLE
            })?;
    let scope = MetadataScope::for_cluster_session_read(grant);
    match deps.block_on(resolve(deps.authority(), &scope, Some(cluster), &hash)) {
        Ok(Some(found)) => Ok(to_cluster_view(&found).map_or_else(
            || wire::encode_not_found(&now),
            |(s, c)| wire::encode_found(&s, c, &now),
        )),
        // SEAM-14 INV-AUZ-41: every miss, one encoding at one instant
        Ok(None) => Ok(wire::encode_not_found(&now)),
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC session resolve: the store was not read");
            Err(store_refusal(e.code()))
        }
    }
}

/// The code a failed store read answers with, classified by the store's own typed code alone (never a count or a
/// timing): CP-019's `MD_QUORUM_UNAVAILABLE` as it is, every other failure `AUZ_DEPENDENCY_UNAVAILABLE`.
// SEAM-20 OD-ERR-18: SEAM-14 §6 "Metadata quorum loss" (never an AUZ code), this SCC answer is an internal wire, so it
// keeps kind quorum_unavailable; the agent renders the management form (dependency_unavailable, detail_code
// MD_QUORUM_UNAVAILABLE)
pub(crate) fn store_refusal(code: ErrorCode) -> ErrorCode {
    if code == md::MD_QUORUM_UNAVAILABLE {
        md::MD_QUORUM_UNAVAILABLE
    } else {
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    }
}

// S4.21: `internal.auz.evaluate`
pub(crate) mod evaluate;
// S4.14: the KmsAdminAssertion evaluate mints after an ALLOW that asked for one
pub(crate) mod kms_assertion;
// S5.8 slice 1, SEAM-14 part I: `internal.auz.evaluate` over the `[System]` target
pub(crate) mod evaluate_system;

#[cfg(test)]
mod tests;
