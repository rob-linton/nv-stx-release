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

use std::sync::Arc;

use nv_stx_config::devmode::FrontierInspect;
use nv_stx_mgmt_api::dispatch::{DEADLINE_NO_WALL_CLOCK, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::HandlerRole;
use nv_stx_types::topology::ServiceRole;

use crate::bootstrap_store::Journal;
use crate::mgmt::cluster_session::StorageScc;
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
}
