//! S4.13 slice 1 (R32/R32a): storage's `CapabilityQuery` answers, packet by packet and through the agent's own
//! `query_capability_report` over the real session. Explicit absent (generic build, no discovery source), the held
//! observed report byte for byte, and no answer at all when nothing definite is held (unknown is never absent).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::VecDeque;

use nv_stx_mgmt_api::scc::{
    CAP_CAPABILITY_REPORT_V1, CapabilityAnswer, CapabilityQuery, CapabilityReport, Hello,
    QueryError, SccTransport, check_capability_report, check_hello_ack, encode_packet,
    may_query_capability, query_capability_report,
};

use super::*;
use crate::capability::Held;

fn token() -> InstanceToken {
    InstanceToken::from_wire(&(1u8..=32).collect::<Vec<_>>()).unwrap()
}

fn launch(held: Held) -> SccLaunch {
    SccLaunch::new(token(), [0xd1; 32]).with_capability(Arc::new(held))
}

/// A handler no capability query may reach.
struct NoHandler;

impl MetadataHandler for NoHandler {
    fn handle(&self, _: &Origin, _: &DispatchRequest) -> DispatchResponse {
        panic!("a capability query reached the metadata handler")
    }
}

fn packet(b: ScBody) -> Vec<u8> {
    encode_packet(b).unwrap()
}

/// The answer of one query on a freshly opened session over `l`.
fn ask(l: &SccLaunch) -> Next {
    let mut s = Session::new(l, &NoHandler);
    assert!(matches!(
        s.on_packet(&packet(ScBody::Hello(Hello::current()))),
        Next::Answer(_)
    ));
    s.on_packet(&packet(ScBody::CapabilityQuery(CapabilityQuery {})))
}

/// The agent's transport straight into storage's session: what the session answers is what the agent receives; a
/// close ends the stream.
struct Bridge<'a> {
    session: Session<'a, NoHandler>,
    inbox: VecDeque<Vec<u8>>,
    closed: bool,
}

impl SccTransport for Bridge<'_> {
    fn send(&mut self, p: &[u8]) -> std::io::Result<()> {
        match self.session.on_packet(p) {
            Next::Answer(out) => self.inbox.extend(out.into_iter().map(packet)),
            Next::Close(_) => self.closed = true,
        }
        Ok(())
    }
    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(self.inbox.pop_front().filter(|_| !self.closed))
    }
}

fn bridged(l: &SccLaunch) -> Result<CapabilityAnswer, QueryError> {
    let mut b = Bridge {
        session: Session::new(l, &NoHandler),
        inbox: VecDeque::new(),
        closed: false,
    };
    query_capability_report(&mut b, &token())
}

/// Every build offers `capability-report.v1`, and the agent's pure check accepts the offer.
#[test]
fn s413_hello_ack_offers_the_capability_report_in_every_build() {
    let l = launch(Held::Absent { reported_at_ms: 1 });
    let mut s = Session::new(&l, &NoHandler);
    let Next::Answer(a) = s.on_packet(&packet(ScBody::Hello(Hello::current()))) else {
        panic!("closed")
    };
    let [ScBody::HelloAck(ack)] = a.as_slice() else {
        panic!("{a:?}")
    };
    assert!(
        ack.capabilities
            .iter()
            .any(|c| c == CAP_CAPABILITY_REPORT_V1)
    );
    assert!(may_query_capability(
        &check_hello_ack(&token(), Role::Storage, ack).unwrap()
    ));
}

/// The start-time answer of this build with no shim source (the generic build, or CP-015 without a source) is the
/// explicit absent one, and a query gets exactly that: empty report, generation 0.
#[test]
fn s413_a_query_is_answered_explicit_absent_without_a_source() {
    let held = crate::capability::at_activation(
        nv_stx_types::id::NodeId::from_bytes([7; 16]).unwrap(),
        nv_stx_config::devmode::NodeMode::Production,
        &crate::config::tests::valid_config("s413-no-shim"),
    );
    assert!(matches!(*held, Held::Absent { .. }), "{held:?}");
    let l = SccLaunch::new(token(), [0xd1; 32]).with_capability(held);
    let Next::Answer(a) = ask(&l) else {
        panic!("closed")
    };
    let [ScBody::CapabilityReport(r)] = a.as_slice() else {
        panic!("{a:?}")
    };
    assert!(r.report_json.is_empty());
    assert_eq!(r.provider_generation, 0);
    assert!(matches!(
        check_capability_report(r),
        Ok(CapabilityAnswer::Absent { .. })
    ));
    // the agent's whole query over the real session agrees
    assert!(matches!(bridged(&l), Ok(CapabilityAnswer::Absent { .. })));
}

/// A held report is answered byte for byte, query after query, from the one value held (no rediscovery).
#[test]
fn s413_a_query_is_answered_with_the_held_report() {
    let report = CapabilityReport::observed(b"{\"x\":1}".to_vec(), 1, 77).unwrap();
    let l = launch(Held::Observed(report.clone()));
    for _ in 0..2 {
        let Next::Answer(a) = ask(&l) else {
            panic!("closed")
        };
        assert_eq!(a, vec![ScBody::CapabilityReport(report.clone())]);
    }
    assert_eq!(
        bridged(&l),
        Ok(CapabilityAnswer::Observed {
            report_json: b"{\"x\":1}".to_vec(),
            provider_generation: 1,
            reported_at_ms: 77,
            claims: Vec::new(),
        })
    );
}

/// Nothing definite held (a configured source failed, or a launch built without an answer): the query gets no answer
/// and the session closes, so the agent has no report: unknown, never absent.
#[test]
fn s413_unavailable_sends_nothing_and_closes() {
    for l in [
        launch(Held::Unavailable),
        SccLaunch::new(token(), [0xd1; 32]),
    ] {
        assert!(matches!(ask(&l), Next::Close(_)));
        assert_eq!(bridged(&l), Err(QueryError::Unavailable));
    }
    // a query before Hello, and a CapabilityReport sent to storage, close the session unanswered too
    let l = launch(Held::Absent { reported_at_ms: 1 });
    let mut s = Session::new(&l, &NoHandler);
    assert!(matches!(
        s.on_packet(&packet(ScBody::CapabilityQuery(CapabilityQuery {}))),
        Next::Close(_)
    ));
    let mut s = Session::new(&l, &NoHandler);
    let _ = s.on_packet(&packet(ScBody::Hello(Hello::current())));
    assert!(matches!(
        s.on_packet(&packet(ScBody::CapabilityReport(CapabilityReport::absent(
            1
        )))),
        Next::Close(_)
    ));
}

/// CP-015's results map to the SCC answers: absent, observed within bounds, unavailable.
#[cfg(feature = "provider-cp-015")]
#[test]
fn s413_cp015_results_map_to_the_scc_answers() {
    use nv_stx_cp_015_nvidia_transport::discovery::Discovery;
    assert!(matches!(
        crate::capability::held_of(Discovery::Absent),
        Held::Absent { .. }
    ));
    assert!(matches!(
        crate::capability::held_of(Discovery::Observed {
            report_json: b"{}".to_vec(),
            provider_generation: 1,
        }),
        Held::Observed(r) if r.report_json == b"{}" && r.provider_generation == 1
    ));
    assert_eq!(
        crate::capability::held_of(Discovery::Unavailable { stage: "load" }),
        Held::Unavailable
    );
    // a result the SCC would refuse (generation 0 with a report) is never held as a report
    assert_eq!(
        crate::capability::held_of(Discovery::Observed {
            report_json: b"{}".to_vec(),
            provider_generation: 0,
        }),
        Held::Unavailable
    );
}
