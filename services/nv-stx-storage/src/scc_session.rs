//! S1.18 cluster session verifier, step 4: storage's Authorization-role answer to the host-internal dispatch operation
//! `internal.auz.session_resolve` (SEAM-17 §3.2.1; SEAM-14 §3.7; nv-stx5's SEAM-03 ruling of 13 November 2026,
//! conditions 1-4), over the supervisor channel `scc_metadata` serves.
//!
//! - **Who.** Only the agent's own dispatches: origin `Host` (the agent's `agent.mgmt.cluster` verifier). A provider
//!   origin (CP-023 or any other) is `AUZ_DENIED` by the allowlist before any handler, so no grant is minted and nothing
//!   is read. Every other Authorization-role operation (`internal.auz.evaluate` included) stays `ERR_UNSUPPORTED`.
//! - **Request.** `DispatchRequest.body` is exactly the 32-byte SHA-256 of the presented access token; any other length
//!   is `ERR_MALFORMED_MESSAGE`, refused before anything else.
//! - **Grant.** One kernel-minted `ClusterSessionReadGrant` per dispatch, after those checks: the dispatch's deadline,
//!   judged on a synchronised kernel clock, at most `CLUSTER_SESSION_GRANT_MAX` (5 s) away, and this instance's
//!   admission as it verifies now. Never cached or reused: the scope built from it is dropped with the answer.
//! - **Answer.** CP-019's `cluster_session::resolve` under that scope, converted (`to_cluster_view`) and encoded
//!   (`nv_stx_auth::cluster_session::wire`, `schemas/rpc/auz/session-resolve.v1.proto`): 200 `FOUND` with the session
//!   view, the principal's standing and the catalog's cluster, or 200 `NOT_FOUND`, one encoding for every miss. A store
//!   failure, no verified cluster identity, no admission feed or a refused grant is `AUZ_DEPENDENCY_UNAVAILABLE` (503),
//!   never `NOT_FOUND`; an unsynchronised clock is `AUZ_TIME_UNTRUSTED`; a passed deadline `ERR_DEADLINE_EXCEEDED`.
//! - **Logs.** Never the hash or any session field: a refusal logs its code only (CP-019 logs a row fault's family and
//!   reason).

use std::future::Future;
use std::io;
use std::time::Duration;

use nv_stx_auth::cluster_session::wire;
use nv_stx_cp_019_tikv_metadata::cluster_session::{resolve, to_cluster_view};
use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_kernel::authority::{LiveAuthority, LocalService};
use nv_stx_metadata::authority::{MetadataAuthority, MetadataScope};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::id::ClusterId;

/// The one Authorization-role operation storage serves.
pub(crate) const OP_SESSION_RESOLVE: &str = "internal.auz.session_resolve";

/// The longest one lookup's grant lives, whatever deadline the dispatch carries: the kernel's own cap, applied here too
/// so a longer budget is never even converted.
const MAX_RESOLVE: Duration = nv_stx_kernel::authority::CLUSTER_SESSION_GRANT_MAX;

/// Whether the Authorization role serves `operation` at all (anything else is `ERR_UNSUPPORTED`).
pub(crate) fn served(operation: &str) -> bool {
    operation == OP_SESSION_RESOLVE
}

/// The Authorization role's allowlist, keyed by origin and deny by default (the SEAM-17 owners' ruling, 13 November
/// 2026): the agent's own (host) dispatches may name [`OP_SESSION_RESOLVE`]; no provider may name anything.
// The owners' ruling: an origin attests who caused the dispatch and grants nothing; this table decides
pub(crate) fn allowed(origin: &Origin, operation: &str) -> bool {
    const HOST: &[&str] = &[OP_SESSION_RESOLVE];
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
    /// The kernel clock, read now.
    fn clock(&self) -> io::Result<nv_stx_kernel_clock::KernelClockReading>;
    /// This instance's admission as it verifies now.
    ///
    /// # Errors
    /// `AUZ_DEPENDENCY_UNAVAILABLE` when the admission feed is not installed or stale.
    fn live(&self) -> Result<Self::Live, ErrorCode>;
    /// Runs `f` to completion on the process's runtime.
    fn block_on<F: Future>(&self, f: F) -> F::Output;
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

/// The dispatch's deadline as a monotonic one, at most [`MAX_RESOLVE`] away, read against the kernel clock.
///
/// # Errors
/// `AUZ_TIME_UNTRUSTED` when the kernel clock is unreadable or not synchronised (a deadline is never judged on an
/// undisciplined clock, SEAM-14 OD-AUZ-05); `ERR_DEADLINE_EXCEEDED` once the deadline has passed.
fn deadline_of(
    deadline_unix_ms: u64,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> Result<nv_stx_errors::Deadline, ErrorCode> {
    let reading = clock
        .ok()
        .filter(nv_stx_kernel_clock::KernelClockReading::synchronised)
        .ok_or(auz::AUZ_TIME_UNTRUSTED)?;
    let now_ms = reading.realtime_ns.div_euclid(1_000_000);
    let left = i128::from(deadline_unix_ms).saturating_sub(now_ms);
    if left <= 0 {
        return Err(err::ERR_DEADLINE_EXCEEDED);
    }
    let left = Duration::from_millis(u64::try_from(left).unwrap_or(u64::MAX)).min(MAX_RESOLVE);
    Ok(nv_stx_errors::Deadline::after(
        std::time::Instant::now(),
        left,
    ))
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
    // fail closed: no verified cluster identity, no lookup (the session's audience could not be checked)
    let cluster = deps.cluster().ok_or(auz::AUZ_DEPENDENCY_UNAVAILABLE)?;
    let deadline = deadline_of(request.deadline_unix_ms, deps.clock())?;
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
        Ok(Some(found)) => Ok(to_cluster_view(&found)
            .map_or_else(wire::encode_not_found, |(s, c)| wire::encode_found(&s, c))),
        // SEAM-14 INV-AUZ-41: every miss, one encoding
        Ok(None) => Ok(wire::encode_not_found()),
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC session resolve: the store was not read");
            Err(auz::AUZ_DEPENDENCY_UNAVAILABLE)
        }
    }
}

#[cfg(test)]
mod tests;
