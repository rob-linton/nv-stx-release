//! Test-clock slice (a): storage's half of the production re-entry's discard of a development test clock's TimeFrontier
//! (SEAM-06 §3.15.6; nv-stx3's SCC-op rulings (1)-(6) and nv-stx5's SEAM-03 rulings (1)-(8), 19 November 2026). One
//! metadata-role `ProductDispatch` operation, `system.time.test_clock_frontier`, that the local agent's re-entry sends
//! under its own (host) origin; CP-019 does the read and the delete (`TikvAuthority::inspect_test_clock_frontier`,
//! `TikvAuthority::discard_test_clock_frontier`).
//!
//! - **Caller** (nv-stx3's condition 2, nv-stx5's condition 6). Admitted only through the session's checks
//!   ([`super::allowed`]: the host origin alone, which is trusted only because the `SO_PEERCRED` peer is the local
//!   `nvstx-agent`; a provider origin is `AUZ_DENIED`, the Authorization role `ERR_UNSUPPORTED`), then rechecked here
//!   before any metadata call: the request names this operation, carries no principal, listener authority, session
//!   generation, target chain, path or query parameter, `If-Match`, idempotency binding or development epoch (the
//!   agent's own internal dispatch has none; anything else is a route's relayed dispatch, `AUZ_DENIED`). There is no
//!   cross-card SCC, so a remote agent never reaches it. No new ScopePurpose (nv-stx3's condition 3): the call is
//!   CP-019-internal, never a scoped grant.
//! - **Body** (JSON, exactly one form): `{"verb":"inspect"}`, or `{"verb":"discard","expected_generation":"<g>"}` with
//!   `g` a canonical non-zero decimal string (SEAM-17 §3.4 generation form); any other body is `ERR_MALFORMED_MESSAGE`.
//! - **Answer** (200): inspect `{"frontier":"absent"}`, `{"frontier":"production"}` or
//!   `{"frontier":"test_clock","generation":"<g>"}`; discard `{"outcome":"discarded"|"kept"|"absent"}`. A refusal is
//!   CP-019's registered problem document (`MD_CONFLICT`: retry; an unknown outcome: the agent re-inspects, a repeat
//!   reads `absent`, nv-stx5's condition 5).
//! - **Audit** (nv-stx3's condition 4): CP-019 writes the one `mgt.devmode.test_clock_frontier_discarded` record in the
//!   discard's transaction, only on `discarded`; a discard needs this process's audit boot epoch, else
//!   `ERR_DEPENDENCY_UNAVAILABLE` before any call.

use nv_stx_cp_019_tikv_metadata::time_state::{
    DiscardAuditIds, FrontierDiscard, TestClockFrontier,
};
use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::Origin;

use super::{ProductHandler, allowed, boot_epoch_of};

/// The operation (verbs `inspect` and `discard`).
pub(crate) const OP_TEST_CLOCK_FRONTIER: &str = "system.time.test_clock_frontier";

/// One verb, parsed from the body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verb {
    /// The read-only inspect.
    Inspect,
    /// The discard of a test-clock frontier at exactly this generation.
    Discard {
        /// The generation the agent's inspect answered.
        expected_generation: u64,
    },
}

/// What the handler calls: CP-019 through the product's authority, or a test's recorder.
pub(crate) trait FrontierStore {
    /// The inspect.
    ///
    /// # Errors
    /// CP-019's refusal code.
    fn inspect(&self) -> Result<TestClockFrontier, ErrorCode>;
    /// The discard.
    ///
    /// # Errors
    /// CP-019's refusal code, or `ERR_DEPENDENCY_UNAVAILABLE` / `ERR_INTERNAL` when its audit IDs cannot be minted.
    fn discard(&self, expected_generation: u64) -> Result<FrontierDiscard, ErrorCode>;
}

/// A canonical non-zero decimal generation (`"1"`, `"42"`; never `"0"`, `"01"`, `"+1"` or an overflow).
fn generation_of(s: &str) -> Option<u64> {
    if s.is_empty() || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The verb of `body` (module docs, "Body"), or `None` for any other body.
pub(crate) fn verb_of(body: &[u8]) -> Option<Verb> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        verb: String,
        #[serde(default)]
        expected_generation: Option<String>,
    }
    let b: Body = serde_json::from_slice(body).ok()?;
    match (b.verb.as_str(), b.expected_generation.as_deref()) {
        ("inspect", None) => Some(Verb::Inspect),
        ("discard", Some(g)) => Some(Verb::Discard {
            expected_generation: generation_of(g)?,
        }),
        _ => None,
    }
}

/// Whether `request` is the local agent's own dispatch of operation `op` (module docs, "Caller"): nothing a route's
/// relayed dispatch carries. Test-clock slice (c)'s `system.time.test_clock_script` uses the same check.
pub(super) fn agents_own(origin: &Origin, request: &DispatchRequest, op: &str) -> bool {
    matches!(origin, Origin::Host)
        && allowed(origin, op)
        && request.operation == op
        && request.principal.is_none()
        && request.authority.is_none()
        && request.principal_state_generation == 0
        && request.target_chain.is_empty()
        && request.path_params.is_empty()
        && request.query.is_empty()
        && request.if_match.is_none()
        && request.idempotency.is_none()
        && request.development_epoch == 0
}

pub(super) fn problem(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id)
        .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
        .unwrap_or(DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
}

pub(super) fn ok(body: serde_json::Value) -> DispatchResponse {
    DispatchResponse {
        status: 200,
        body: body.to_string().into_bytes(),
        etag_revision: None,
        audit_ref: Vec::new(),
    }
}

/// The inspect answer's body.
pub(crate) fn inspect_body(f: TestClockFrontier) -> serde_json::Value {
    match f {
        TestClockFrontier::Absent => serde_json::json!({"frontier": "absent"}),
        TestClockFrontier::Production => serde_json::json!({"frontier": "production"}),
        TestClockFrontier::TestClock { generation } => {
            serde_json::json!({"frontier": "test_clock", "generation": generation.to_string()})
        }
    }
}

/// The discard answer's body.
pub(crate) fn discard_body(d: FrontierDiscard) -> serde_json::Value {
    let outcome = match d {
        FrontierDiscard::Discarded => "discarded",
        FrontierDiscard::Kept => "kept",
        FrontierDiscard::Absent => "absent",
    };
    serde_json::json!({"outcome": outcome})
}

/// `system.time.test_clock_frontier` over `store` (module docs): the caller and the body are checked before any call.
pub(crate) fn answer(
    store: &dyn FrontierStore,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
) -> DispatchResponse {
    // SEAM-03 INV-MD-02: (nv-stx5's condition 6, nv-stx3's condition 2) the local agent's own dispatch alone, refused
    // before any metadata call
    if !agents_own(origin, request, OP_TEST_CLOCK_FRONTIER) {
        tracing::warn!(
            "SCC test-clock frontier: refused, not the local agent's own dispatch (before any metadata call)"
        );
        return problem(auz::AUZ_DENIED, id);
    }
    let Some(verb) = verb_of(&request.body) else {
        tracing::warn!("SCC test-clock frontier: refused, a malformed body");
        return problem(err::ERR_MALFORMED_MESSAGE, id);
    };
    match verb {
        Verb::Inspect => match store.inspect() {
            Ok(f) => ok(inspect_body(f)),
            Err(code) => {
                tracing::warn!(%code, "SCC test-clock frontier: the inspect was refused by CP-019");
                problem(code, id)
            }
        },
        Verb::Discard {
            expected_generation,
        } => match store.discard(expected_generation) {
            Ok(d) => {
                tracing::info!(
                    expected_generation,
                    outcome = ?d,
                    "SCC test-clock frontier: discard answered"
                );
                ok(discard_body(d))
            }
            Err(code) => {
                tracing::warn!(
                    %code,
                    expected_generation,
                    "SCC test-clock frontier: the discard was refused by CP-019 (the agent re-inspects)"
                );
                problem(code, id)
            }
        },
    }
}

impl FrontierStore for ProductHandler {
    fn inspect(&self) -> Result<TestClockFrontier, ErrorCode> {
        self.rt
            .block_on(self.authority.authority().inspect_test_clock_frontier())
            .map_err(|e| e.code())
    }

    fn discard(&self, expected_generation: u64) -> Result<FrontierDiscard, ErrorCode> {
        // a live audit source names this process's real boot epoch, never 0; without one nothing is written
        let Some(boot_epoch) = boot_epoch_of(self.boot_epoch) else {
            tracing::warn!("SCC test-clock frontier: no audit boot epoch; the discard is refused");
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        };
        // AuditEventId (0x00A3) is the storage kernel's to mint (SEAM-02)
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let Ok(event_id) = nv_stx_kernel::ids::mint::<
            nv_stx_kernel::ids::Storage,
            nv_stx_types::id::AuditEventKind,
        >(&mut entropy) else {
            tracing::error!("SCC test-clock frontier: no AuditEventId drawn");
            return Err(err::ERR_INTERNAL);
        };
        let ids = DiscardAuditIds {
            event_id,
            occurred_ns: crate::exec::audit_s1::wall_ns().max(1),
            boot_epoch,
        };
        self.rt
            .block_on(
                self.authority
                    .authority()
                    .discard_test_clock_frontier(expected_generation, &ids),
            )
            .map_err(|e| e.code())
    }
}

#[cfg(test)]
mod tests;
