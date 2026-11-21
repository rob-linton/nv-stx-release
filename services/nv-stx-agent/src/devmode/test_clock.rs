//! Test-clock slice (a): the production re-entry's fifth requirement, `test_clock_frontiers_discarded` (SEAM-06
//! §3.15.6; nv-stx3's SEAM-17/19 rulings (1)-(5) and SCC-op rulings (1)-(6), nv-stx5's SEAM-03 rulings (1)-(8),
//! 19 November 2026). A TimeFrontier that a development test clock certified must never become a production node's
//! rollback floor, so re-entry discards it first.
//!
//! - **Source** ([`FrontierSource`]): storage's `system.time.test_clock_frontier` operation, sent to its metadata
//!   role over the agent's one storage SCC session under the agent's own (host) origin, with nothing a route's dispatch
//!   carries ([`SccFrontiers`]). Storage asks CP-019; there is no other path from the agent to the frontier.
//! - **Order** ([`discard_then_inspect`], nv-stx3's condition 4): an inspect; a test-clock frontier is discarded at the
//!   generation that inspect answered; then a second inspect is what the re-entry evaluates. Idempotent and convergent:
//!   a repeat, a lost race (`kept`) or an unknown discard outcome is settled by the second read, and an `absent` there
//!   (the discard committed) meets the requirement (nv-stx5's condition 5).
//! - **Fail closed** (conditions 3 and 5): no source, storage unreachable, a non-200 answer or an unreadable body is no
//!   answer, and the requirement stays `pending`; only `absent` or `production` meet it, so a card that never used the
//!   test clock meets it at once.
//! - **The view** inspects only; it never discards.
//! - **Agent-only card** (slice (a2), nv-stx3's SEAM-17/19 ruling on (a)'s M1, 19 November 2026;
//!   [`agent_only_without_storage_launch`]): the requirement reads met with no storage call only when BOTH this node
//!   has no storage role (the agent's own start decision: no storage launcher, and on a bed no bed storage token) AND
//!   the agent's host journal, cleanly replayed, holds no storage `RoleActivation` (`0x0084`) record at all. The
//!   helper starts or restarts nv-stx-storage only bound to the role's current `active` record of that type
//!   (`nv-stx-helper` `unit_control::current_activation`), and the record type is never folded away by compaction
//!   (`crate::journal::fold::FOLD_ELIGIBLE`), so no record proves no storage launch through this journal, in the current
//!   development epoch or any earlier one. The role alone is never enough: the role is local and editable, so a card
//!   that launched storage and then lost the role still holds the record and is asked through storage (pending while
//!   storage is unreachable). A read-only journal or an undecodable record proves nothing and is the storage path too.
//!   No new record type.

use std::num::NonZeroU64;
use std::sync::Arc;

use nv_stx_config::devmode::FrontierInspect;
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_locks::time::test_clock::{Script, ScriptError, Step};
use nv_stx_mgmt_api::dispatch::{DEADLINE_NO_WALL_CLOCK, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::HandlerRole;
use nv_stx_types::topology::ServiceRole;

use crate::bootstrap_store::Journal;
use crate::mgmt::cluster_session::{SccFailure, StorageScc};
use crate::mgmt::listener::mint_request_id;
use crate::mgmt::role_launch;

/// Storage's metadata-role operation (verbs `inspect` and `discard`).
pub(crate) const OP_TEST_CLOCK_FRONTIER: &str = "system.time.test_clock_frontier";

/// Storage's answer to a discard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Discard {
    /// The test-clock frontier was deleted (with its audit record).
    Discarded,
    /// A production frontier, or a test-clock one at another generation: nothing written.
    Kept,
    /// No frontier: nothing written.
    Absent,
}

/// Where the re-entry reads and discards the test-clock frontier.
pub(crate) trait FrontierSource: Send + Sync {
    /// The inspect; `None` when there is no answer (storage unreachable, a refusal, an unreadable body).
    fn inspect(&self) -> Option<FrontierInspect>;
    /// The discard of a test-clock frontier at `expected_generation`; `None` when there is no answer (the outcome may
    /// be unknown: the caller reads again).
    fn discard(&self, expected_generation: u64) -> Option<Discard>;
}

/// The agent's storage SCC as the [`FrontierSource`].
pub(crate) struct SccFrontiers {
    scc: Arc<dyn StorageScc>,
}

impl SccFrontiers {
    /// The source over the agent's storage SCC.
    pub(crate) fn new(scc: Arc<dyn StorageScc>) -> Self {
        Self { scc }
    }

    /// One dispatch of the operation with `body`; `None` for no 200 answer.
    fn send(&self, body: serde_json::Value) -> Option<DispatchResponse> {
        let id = mint_request_id()?;
        // SEAM-17 INV-MGT-26: the agent's own internal dispatch: no principal, authority, chain or binding, which
        // storage refuses
        let rq = DispatchRequest {
            request_id: id.as_bytes().to_vec(),
            operation: OP_TEST_CLOCK_FRONTIER.to_owned(),
            body: body.to_string().into_bytes(),
            deadline_unix_ms: DEADLINE_NO_WALL_CLOCK,
            ..DispatchRequest::default()
        };
        match self.scc.dispatch(HandlerRole::Metadata, &rq) {
            Ok(a) if a.status == 200 => Some(a),
            Ok(a) => {
                tracing::warn!(
                    status = a.status,
                    "development re-entry: storage refused the test-clock frontier operation"
                );
                None
            }
            Err(e) => {
                tracing::warn!(error = %e, "development re-entry: storage was not reached for the test-clock frontier");
                None
            }
        }
    }
}

/// The inspect answer's body (`{"frontier": ...}`), or `None` for any other.
pub(crate) fn inspect_of(body: &[u8]) -> Option<FrontierInspect> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        frontier: String,
        #[serde(default)]
        generation: Option<String>,
    }
    let b: Body = serde_json::from_slice(body).ok()?;
    match (b.frontier.as_str(), b.generation.as_deref()) {
        ("absent", None) => Some(FrontierInspect::Absent),
        ("production", None) => Some(FrontierInspect::Production),
        ("test_clock", Some(g)) if !g.starts_with('0') && g.bytes().all(|c| c.is_ascii_digit()) => {
            Some(FrontierInspect::TestClock {
                generation: g.parse().ok()?,
            })
        }
        _ => None,
    }
}

/// The discard answer's body (`{"outcome": ...}`), or `None` for any other.
pub(crate) fn discard_of(body: &[u8]) -> Option<Discard> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        outcome: String,
    }
    let b: Body = serde_json::from_slice(body).ok()?;
    match b.outcome.as_str() {
        "discarded" => Some(Discard::Discarded),
        "kept" => Some(Discard::Kept),
        "absent" => Some(Discard::Absent),
        _ => None,
    }
}

impl FrontierSource for SccFrontiers {
    fn inspect(&self) -> Option<FrontierInspect> {
        let a = self.send(serde_json::json!({"verb": "inspect"}))?;
        let got = inspect_of(&a.body);
        if got.is_none() {
            tracing::warn!(
                "development re-entry: storage's test-clock frontier inspect answer is unreadable"
            );
        }
        got
    }

    fn discard(&self, expected_generation: u64) -> Option<Discard> {
        let a = self.send(serde_json::json!({
            "verb": "discard",
            "expected_generation": expected_generation.to_string(),
        }))?;
        discard_of(&a.body)
    }
}

/// The re-entry's read of the test-clock frontier (module docs, "Order"): inspect, discard a test-clock frontier at
/// the generation inspected, then inspect again; the answer is what the evaluation reads (`None`: no answer).
pub(crate) fn discard_then_inspect(source: Option<&dyn FrontierSource>) -> Option<FrontierInspect> {
    let Some(source) = source else {
        tracing::warn!(
            "development re-entry: no test-clock frontier source; the requirement stays pending"
        );
        return None;
    };
    match source.inspect()? {
        FrontierInspect::TestClock { generation } => {
            let outcome = source.discard(generation);
            tracing::info!(
                generation,
                outcome = ?outcome,
                "development re-entry: a test-clock TimeFrontier was found; discard sent, reading again"
            );
            source.inspect()
        }
        other => Some(other),
    }
}

/// Slice (a2) (module docs, "Agent-only card"): whether the requirement reads met with no storage call. `storage_role`
/// is the agent's start decision (`None`: never set, read as a storage role); `journal` the agent's host journal.
/// True only with no storage role AND a cleanly replayed journal holding no storage `RoleActivation` record; anything
/// else (a role, a record, a read-only journal, an undecodable record) is false, and the caller asks storage.
pub(crate) fn agent_only_without_storage_launch(
    storage_role: Option<bool>,
    journal: &dyn Journal,
) -> bool {
    if storage_role != Some(false) {
        return false;
    }
    match role_launch::fold(journal, ServiceRole::Storage) {
        Ok(None) => {
            tracing::info!(
                "development re-entry: no storage role and no storage launch record in the host journal; \
                 test_clock_frontiers_discarded is met without asking storage"
            );
            true
        }
        Ok(Some(f)) => {
            tracing::warn!(
                last_seq = f.last.seq,
                last_state = f.last.record.state.name(),
                "development re-entry: no storage role now, but the host journal records a storage activation, so \
                 storage may have run; the test-clock frontier is asked through storage"
            );
            false
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "development re-entry: the host journal's storage launch records cannot be read; the test-clock \
                 frontier is asked through storage"
            );
            false
        }
    }
}

// ---- Test clock (c): the development test clock's script (nv-stx3's SEAM-17/18/19 rulings (i)-(iv), nv-stx's SEAM-19
// conditions, 20 November 2026)
//
// - **Route.** A development session's `PUT`/`GET /dev/v1/sessions/{ds}/cards/{node_id}/test-clock` reaches this card
//   as `dev.test_clock.set` / `dev.test_clock.get` (`crate::mgmt::console::dev`), after the §3.12 checks (a dev
//   session, this card in `Development` at the session's pinned epoch).
// - **Bounds** ([`check_script`]): the one constructor, `nv_stx_locks::time::test_clock::Script::new`, before storage
//   is asked; a refused script is `MGT_FIELD_INVALID` and nothing is sent.
// - **Storage** ([`ScriptSink`], [`SccScripts`]): storage's `system.time.test_clock_script` over the agent's storage
//   SCC under its own (host) origin, `set` naming the request's epoch; storage checks its own epoch again
//   (`MGT_DEV_MODE_REQUIRED`) and holds the script in memory for that epoch only.
// - **Production re-entry** ([`clear_script`]): the requalification clears it; no answer reads pending.

/// Storage's metadata-role operation (verbs `set`, `get` and `clear`).
pub(crate) const OP_TEST_CLOCK_SCRIPT: &str = "system.time.test_clock_script";

const NS_PER_MS: u64 = 1_000_000;

/// One step: `jump_ms` from `at_ms` after storage installs the script.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SpecStep {
    pub(crate) at_ms: u64,
    pub(crate) jump_ms: i64,
}

/// A development test-clock script as the route and storage carry it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScriptSpec {
    pub(crate) offset_ms: i64,
    pub(crate) uncertainty_ms: u32,
    pub(crate) steps: Vec<SpecStep>,
}

/// The script's bounds, through the one constructor (steps counted from boottime 0; storage counts them from its
/// install and checks again).
///
/// # Errors
/// The constructor's refusal; a step instant past the nanosecond range is `OutOfRange`.
pub(crate) fn check_script(spec: &ScriptSpec) -> Result<(), ScriptError> {
    let steps = spec
        .steps
        .iter()
        .map(|s| {
            s.at_ms
                .checked_mul(NS_PER_MS)
                .map(|at_boottime_ns| Step {
                    at_boottime_ns,
                    delta_ms: s.jump_ms,
                })
                .ok_or(ScriptError::OutOfRange)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Script::new(spec.offset_ms, spec.uncertainty_ms, steps).map(|_| ())
}

/// Storage's test-clock script, as the development route and the re-entry reach it.
pub(crate) trait ScriptSink: Send + Sync {
    /// Installs `spec` for the development epoch `epoch`; storage's answer, the script it holds.
    ///
    /// # Errors
    /// The code the route answers: storage's `MGT_DEV_MODE_REQUIRED` or `MGT_FIELD_INVALID`, `ERR_OUTCOME_UNKNOWN`
    /// when storage may have acted without answering, `ERR_DEPENDENCY_UNAVAILABLE` otherwise.
    fn set(&self, epoch: NonZeroU64, spec: &ScriptSpec) -> Result<ScriptSpec, ErrorCode>;
    /// The script storage holds in its active epoch (`None`: none).
    ///
    /// # Errors
    /// `ERR_DEPENDENCY_UNAVAILABLE`: no readable answer.
    fn get(&self) -> Result<Option<ScriptSpec>, ErrorCode>;
    /// Removes the script; whether one was held (`None`: no answer).
    fn clear(&self) -> Option<bool>;
}

/// The agent's storage SCC as the [`ScriptSink`].
pub(crate) struct SccScripts {
    scc: Arc<dyn StorageScc>,
}

/// The answer of a `set` or `get` (`script` `null`: none).
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Held {
    #[serde(default)]
    development_epoch: Option<String>,
    script: Option<ScriptSpec>,
}

impl SccScripts {
    /// The sink over the agent's storage SCC.
    pub(crate) fn new(scc: Arc<dyn StorageScc>) -> Self {
        Self { scc }
    }

    /// One dispatch of the operation with `body`.
    fn send(&self, body: serde_json::Value) -> Result<DispatchResponse, ErrorCode> {
        let id = mint_request_id().ok_or(err::ERR_INTERNAL)?;
        // SEAM-17 INV-MGT-26: the agent's own internal dispatch: no principal, authority, chain or binding, which
        // storage refuses
        let rq = DispatchRequest {
            request_id: id.as_bytes().to_vec(),
            operation: OP_TEST_CLOCK_SCRIPT.to_owned(),
            body: body.to_string().into_bytes(),
            deadline_unix_ms: DEADLINE_NO_WALL_CLOCK,
            ..DispatchRequest::default()
        };
        match self.scc.dispatch(HandlerRole::Metadata, &rq) {
            Ok(a) => Ok(a),
            Err(SccFailure::Unknown) => {
                tracing::warn!(
                    "test clock: storage did not answer the script operation after it was sent"
                );
                Err(err::ERR_OUTCOME_UNKNOWN)
            }
            Err(e) => {
                tracing::warn!(error = %e, "test clock: storage was not reached for the script operation");
                Err(err::ERR_DEPENDENCY_UNAVAILABLE)
            }
        }
    }

    /// A 200 answer's held script, or the route's code for any other answer.
    fn held(a: &DispatchResponse) -> Result<Option<ScriptSpec>, ErrorCode> {
        if a.status != 200 {
            #[derive(serde::Deserialize)]
            struct Problem {
                detail_code: Option<String>,
            }
            let code = serde_json::from_slice::<Problem>(&a.body)
                .ok()
                .and_then(|p| p.detail_code);
            tracing::warn!(
                status = a.status,
                detail_code = code.as_deref().unwrap_or("-"),
                "test clock: storage refused the script operation"
            );
            // storage's own decisions pass through; anything else is storage not available for this
            return Err(match code.as_deref() {
                Some("MGT_DEV_MODE_REQUIRED") => mgt::MGT_DEV_MODE_REQUIRED,
                Some("MGT_FIELD_INVALID") => mgt::MGT_FIELD_INVALID,
                _ => err::ERR_DEPENDENCY_UNAVAILABLE,
            });
        }
        let h: Held = serde_json::from_slice(&a.body).map_err(|_| {
            tracing::warn!("test clock: storage's script answer is unreadable");
            err::ERR_DEPENDENCY_UNAVAILABLE
        })?;
        match (h.development_epoch, h.script) {
            (Some(_), Some(s)) => Ok(Some(s)),
            (None, None) => Ok(None),
            _ => {
                tracing::warn!("test clock: storage's script answer is unreadable");
                Err(err::ERR_DEPENDENCY_UNAVAILABLE)
            }
        }
    }
}

impl ScriptSink for SccScripts {
    fn set(&self, epoch: NonZeroU64, spec: &ScriptSpec) -> Result<ScriptSpec, ErrorCode> {
        let a = self.send(serde_json::json!({
            "verb": "set",
            "development_epoch": epoch.get().to_string(),
            "script": spec,
        }))?;
        match Self::held(&a) {
            Ok(Some(s)) => Ok(s),
            Err(code) if a.status != 200 => Err(code),
            // a 200 that does not say what storage now holds (no script, or unreadable): storage acted, so the
            // outcome is unknown, never "not available"
            _ => Err(err::ERR_OUTCOME_UNKNOWN),
        }
    }

    fn get(&self) -> Result<Option<ScriptSpec>, ErrorCode> {
        let a = self.send(serde_json::json!({"verb": "get"}))?;
        Self::held(&a)
    }

    fn clear(&self) -> Option<bool> {
        let a = self.send(serde_json::json!({"verb": "clear"})).ok()?;
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Cleared {
            cleared: bool,
        }
        if a.status != 200 {
            tracing::warn!(
                status = a.status,
                "test clock: storage refused the script clear"
            );
            return None;
        }
        serde_json::from_slice::<Cleared>(&a.body)
            .ok()
            .map(|c| c.cleared)
    }
}

/// The re-entry's clear of storage's test-clock script: true when storage answered (cleared, or none was held);
/// false with no sink or no answer (the requirement stays pending, fail closed).
pub(crate) fn clear_script(sink: Option<&dyn ScriptSink>) -> bool {
    let Some(sink) = sink else {
        tracing::warn!(
            "development re-entry: no test-clock script sink; the test-clock state stays pending"
        );
        return false;
    };
    match sink.clear() {
        Some(cleared) => {
            tracing::info!(
                cleared,
                "development re-entry: storage's test-clock script cleared"
            );
            true
        }
        None => {
            tracing::warn!(
                "development re-entry: storage did not answer the test-clock script clear; the requirement stays \
                 pending"
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use std::sync::Mutex;

    use nv_stx_mgmt_api::scc::{ProviderOrigin, StorageDiscoveryReport};

    use super::*;
    use crate::mgmt::cluster_session::SccFailure;

    /// A storage SCC that records each request and answers from a script.
    struct Scc {
        sent: Mutex<Vec<(HandlerRole, DispatchRequest)>>,
        answers: Mutex<Vec<Result<DispatchResponse, SccFailure>>>,
    }

    impl StorageScc for Scc {
        fn dispatch(
            &self,
            handler: HandlerRole,
            request: &DispatchRequest,
        ) -> Result<DispatchResponse, SccFailure> {
            self.sent.lock().unwrap().push((handler, request.clone()));
            self.answers.lock().unwrap().remove(0)
        }
        fn forward(
            &self,
            _: HandlerRole,
            _: &[u8; 16],
            _: &[u8],
            _: ProviderOrigin,
        ) -> Result<DispatchResponse, SccFailure> {
            panic!("the re-entry never forwards")
        }
        fn storage_discovery(&self) -> Result<StorageDiscoveryReport, SccFailure> {
            Err(SccFailure::NotSent)
        }
    }

    fn ok(body: &str) -> Result<DispatchResponse, SccFailure> {
        Ok(DispatchResponse {
            status: 200,
            body: body.as_bytes().to_vec(),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
    }

    fn scc(answers: Vec<Result<DispatchResponse, SccFailure>>) -> Arc<Scc> {
        Arc::new(Scc {
            sent: Mutex::new(Vec::new()),
            answers: Mutex::new(answers),
        })
    }

    /// The wire: inspect, then a discard at the inspected generation, then inspect again, each the agent's own
    /// metadata-role dispatch of the one operation (no principal, authority or chain); `absent` after the discard
    /// meets the requirement.
    #[test]
    fn tclk_a_the_reentry_inspects_discards_at_the_generation_then_reads_again() {
        let s = scc(vec![
            ok(r#"{"frontier":"test_clock","generation":"7"}"#),
            ok(r#"{"outcome":"discarded"}"#),
            ok(r#"{"frontier":"absent"}"#),
        ]);
        let src = SccFrontiers::new(Arc::clone(&s) as Arc<dyn StorageScc>);
        assert_eq!(
            discard_then_inspect(Some(&src)),
            Some(FrontierInspect::Absent)
        );
        let sent = s.sent.lock().unwrap();
        let bodies: Vec<serde_json::Value> = sent
            .iter()
            .map(|(_, r)| serde_json::from_slice(&r.body).unwrap())
            .collect();
        assert_eq!(
            bodies,
            vec![
                serde_json::json!({"verb": "inspect"}),
                serde_json::json!({"verb": "discard", "expected_generation": "7"}),
                serde_json::json!({"verb": "inspect"}),
            ]
        );
        for (role, r) in sent.iter() {
            assert_eq!(*role, HandlerRole::Metadata);
            assert_eq!(r.operation, OP_TEST_CLOCK_FRONTIER);
            assert!(r.principal.is_none() && r.authority.is_none() && r.target_chain.is_empty());
        }
    }

    /// A card that never used the test clock (`absent`) or holds a production frontier is answered by one inspect,
    /// never a discard.
    #[test]
    fn tclk_a_a_never_used_card_is_one_inspect_and_no_discard() {
        for body in [r#"{"frontier":"absent"}"#, r#"{"frontier":"production"}"#] {
            let s = scc(vec![ok(body)]);
            let src = SccFrontiers::new(Arc::clone(&s) as Arc<dyn StorageScc>);
            assert!(discard_then_inspect(Some(&src)).is_some());
            assert_eq!(s.sent.lock().unwrap().len(), 1, "{body}");
        }
    }

    /// Fail closed: storage unreachable, a refusal, an unreadable body, and no source at all are no answer; an unknown
    /// discard outcome is settled by the second read (nv-stx5's condition 5).
    #[test]
    fn tclk_a_no_answer_is_none_and_an_unknown_discard_is_settled_by_the_read() {
        let refused = Ok(DispatchResponse {
            status: 503,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        });
        for a in [
            Err(SccFailure::NotSent),
            Err(SccFailure::Unknown),
            refused,
            ok(r#"{"frontier":"gone"}"#),
            ok(r#"{"frontier":"test_clock","generation":"07"}"#),
            ok(r#"{"frontier":"absent","generation":"1"}"#),
        ] {
            let s = scc(vec![a]);
            let src = SccFrontiers::new(Arc::clone(&s) as Arc<dyn StorageScc>);
            assert_eq!(discard_then_inspect(Some(&src)), None);
        }
        assert_eq!(discard_then_inspect(None), None);
        let s = scc(vec![
            ok(r#"{"frontier":"test_clock","generation":"3"}"#),
            Err(SccFailure::Unknown),
            ok(r#"{"frontier":"absent"}"#),
        ]);
        let src = SccFrontiers::new(Arc::clone(&s) as Arc<dyn StorageScc>);
        assert_eq!(
            discard_then_inspect(Some(&src)),
            Some(FrontierInspect::Absent)
        );
        assert_eq!(discard_of(br#"{"outcome":"kept"}"#), Some(Discard::Kept));
        assert_eq!(discard_of(br#"{"outcome":"maybe"}"#), None);
    }

    // ---- test clock (c)

    fn spec(steps: &[(u64, i64)]) -> ScriptSpec {
        ScriptSpec {
            offset_ms: -5,
            uncertainty_ms: 250,
            steps: steps
                .iter()
                .map(|&(at_ms, jump_ms)| SpecStep { at_ms, jump_ms })
                .collect(),
        }
    }

    fn problem(status: u32, code: &str) -> Result<DispatchResponse, SccFailure> {
        Ok(DispatchResponse {
            status,
            body: serde_json::json!({"detail_code": code})
                .to_string()
                .into_bytes(),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
    }

    /// The bounds are the one constructor's: 16 steps and 60 000 ms pass; 17 steps, 60 001 ms, a zero jump, steps out
    /// of order or repeated, a step past the nanosecond range and an offset past it are refused.
    #[test]
    fn tclk_c_check_script_is_the_constructors_bounds() {
        let sixteen: Vec<(u64, i64)> = (1..=16).map(|i| (i, 1)).collect();
        let seventeen: Vec<(u64, i64)> = (1..=17).map(|i| (i, 1)).collect();
        let mut wide = spec(&[]);
        wide.uncertainty_ms = 60_000;
        assert_eq!(check_script(&wide), Ok(()));
        assert_eq!(check_script(&spec(&sixteen)), Ok(()));
        assert_eq!(check_script(&spec(&[(1, -2_000), (3, 120_000)])), Ok(()));
        wide.uncertainty_ms = 60_001;
        assert_eq!(check_script(&wide), Err(ScriptError::UncertaintyTooWide));
        assert_eq!(
            check_script(&spec(&seventeen)),
            Err(ScriptError::TooManySteps)
        );
        assert_eq!(check_script(&spec(&[(1, 0)])), Err(ScriptError::ZeroStep));
        assert_eq!(
            check_script(&spec(&[(2, 1), (1, 1)])),
            Err(ScriptError::StepsOutOfOrder)
        );
        assert_eq!(
            check_script(&spec(&[(2, 1), (2, 1)])),
            Err(ScriptError::StepsOutOfOrder)
        );
        assert_eq!(
            check_script(&spec(&[(u64::MAX, 1)])),
            Err(ScriptError::OutOfRange)
        );
        let mut far = spec(&[]);
        far.offset_ms = i64::MAX;
        assert_eq!(check_script(&far), Err(ScriptError::OutOfRange));
    }

    /// The wire: a set is the agent's own metadata-role dispatch of the one operation (no principal, authority or
    /// chain) naming the epoch and the script; storage's held script is the answer; a get with none reads `None`; a
    /// clear reads storage's `cleared`.
    #[test]
    fn tclk_c_the_sink_sends_the_agents_own_set_get_and_clear() {
        let held = serde_json::json!({
            "development_epoch": "3",
            "script": {"offset_ms": -5, "uncertainty_ms": 250, "steps": [{"at_ms": 1, "jump_ms": 2}]},
        })
        .to_string();
        let s = scc(vec![
            ok(&held),
            ok(&held),
            ok(r#"{"script":null}"#),
            ok(r#"{"cleared":true}"#),
        ]);
        let sink = SccScripts::new(Arc::clone(&s) as Arc<dyn StorageScc>);
        let want = spec(&[(1, 2)]);
        assert_eq!(
            sink.set(NonZeroU64::new(3).unwrap(), &want),
            Ok(want.clone())
        );
        assert_eq!(sink.get(), Ok(Some(want)));
        assert_eq!(sink.get(), Ok(None));
        assert_eq!(sink.clear(), Some(true));
        let sent = s.sent.lock().unwrap();
        let bodies: Vec<serde_json::Value> = sent
            .iter()
            .map(|(_, r)| serde_json::from_slice(&r.body).unwrap())
            .collect();
        assert_eq!(
            bodies,
            vec![
                serde_json::json!({
                    "verb": "set",
                    "development_epoch": "3",
                    "script": {"offset_ms": -5, "uncertainty_ms": 250, "steps": [{"at_ms": 1, "jump_ms": 2}]},
                }),
                serde_json::json!({"verb": "get"}),
                serde_json::json!({"verb": "get"}),
                serde_json::json!({"verb": "clear"}),
            ]
        );
        for (role, r) in sent.iter() {
            assert_eq!(*role, HandlerRole::Metadata);
            assert_eq!(r.operation, OP_TEST_CLOCK_SCRIPT);
            assert!(r.principal.is_none() && r.authority.is_none() && r.target_chain.is_empty());
            assert_eq!(r.development_epoch, 0);
        }
    }

    /// Storage's refusals: its own epoch check (`MGT_DEV_MODE_REQUIRED`) and bounds (`MGT_FIELD_INVALID`) pass through;
    /// a caller refusal, a get's unreadable answer or storage unreachable is `ERR_DEPENDENCY_UNAVAILABLE`; a lost answer
    /// after the send, or a set's 200 that does not name the script it holds, is `ERR_OUTCOME_UNKNOWN`; a clear with no
    /// answer is `None` and the re-entry's clear is false.
    #[test]
    fn tclk_c_the_sink_maps_storages_refusals() {
        let one = |a| {
            let s = scc(vec![a]);
            SccScripts::new(Arc::clone(&s) as Arc<dyn StorageScc>)
                .set(NonZeroU64::new(3).unwrap(), &spec(&[]))
        };
        assert_eq!(
            one(problem(409, "MGT_DEV_MODE_REQUIRED")),
            Err(mgt::MGT_DEV_MODE_REQUIRED)
        );
        assert_eq!(
            one(problem(422, "MGT_FIELD_INVALID")),
            Err(mgt::MGT_FIELD_INVALID)
        );
        assert_eq!(
            one(problem(403, "AUZ_DENIED")),
            Err(err::ERR_DEPENDENCY_UNAVAILABLE)
        );
        assert_eq!(one(ok("{}")), Err(err::ERR_OUTCOME_UNKNOWN));
        assert_eq!(one(ok("not json")), Err(err::ERR_OUTCOME_UNKNOWN));
        assert_eq!(one(ok(r#"{"script":null}"#)), Err(err::ERR_OUTCOME_UNKNOWN));
        let s = scc(vec![ok("not json")]);
        assert_eq!(
            SccScripts::new(Arc::clone(&s) as Arc<dyn StorageScc>).get(),
            Err(err::ERR_DEPENDENCY_UNAVAILABLE)
        );
        assert_eq!(
            one(Err(SccFailure::NotSent)),
            Err(err::ERR_DEPENDENCY_UNAVAILABLE)
        );
        assert_eq!(one(Err(SccFailure::Unknown)), Err(err::ERR_OUTCOME_UNKNOWN));
        let s = scc(vec![Err(SccFailure::NotSent)]);
        let sink = SccScripts::new(Arc::clone(&s) as Arc<dyn StorageScc>);
        assert!(!clear_script(Some(&sink)));
        assert!(!clear_script(None));
        let s = scc(vec![ok(r#"{"cleared":false}"#)]);
        let sink = SccScripts::new(Arc::clone(&s) as Arc<dyn StorageScc>);
        assert!(clear_script(Some(&sink)));
    }
}
