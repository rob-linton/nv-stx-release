//! The §3.11.1 evaluation rules, the status mapping, the body and the request routing (S5.8 slice 4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use core::cell::Cell;

use super::*;

/// Inputs whose answers the test sets.
struct Fake {
    endpoints: Cell<Result<(), ReasonCode>>,
    authority: Cell<Result<(), ReasonCode>>,
    metadata: Cell<Result<(), ReasonCode>>,
    clock: Cell<Result<(), ReasonCode>>,
    drain: Cell<bool>,
}

impl Fake {
    fn good() -> Fake {
        Fake {
            endpoints: Cell::new(Ok(())),
            authority: Cell::new(Ok(())),
            metadata: Cell::new(Ok(())),
            clock: Cell::new(Ok(())),
            drain: Cell::new(false),
        }
    }
}

impl ReadinessInputs for Fake {
    fn endpoints_loaded(&self, _: &OpaquePoolRef) -> Result<(), ReasonCode> {
        self.endpoints.get()
    }
    fn service_generation_current(&self) -> Result<InstanceGeneration, ReasonCode> {
        Ok(InstanceGeneration::new(42).unwrap())
    }
    fn authority_valid(&self) -> Result<(), ReasonCode> {
        self.authority.get()
    }
    fn metadata_reachable(&self) -> Result<(), ReasonCode> {
        self.metadata.get()
    }
    fn clock_trusted(&self) -> Result<(), ReasonCode> {
        self.clock.get()
    }
    fn transport_capacity(&self) -> Result<(), ReasonCode> {
        Ok(())
    }
    fn drain_requested(&self) -> bool {
        self.drain.get()
    }
}

fn tok(s: &str) -> Token {
    Token::new(s).unwrap()
}

fn evaluator() -> Evaluator {
    Evaluator::new(
        tok("m_a1"),
        tok("p_5be0c1"),
        ConfigGeneration::new(17).unwrap(),
        InstanceGeneration::new(1).unwrap(),
    )
}

/// An evaluator that has risen (three good evaluations).
fn risen(f: &Fake) -> Evaluator {
    let mut e = evaluator();
    for i in 0..RISE_AFTER {
        let r = e.evaluate(f, u64::from(i));
        if i + 1 < RISE_AFTER {
            assert_eq!(
                (r.state, r.reason),
                (ReadinessState::NotReady, ReasonCode::Starting)
            );
        } else {
            assert_eq!((r.state, r.reason), (ReadinessState::Ready, ReasonCode::Ok));
        }
    }
    e
}

#[test]
fn the_status_mapping_is_the_seam_table() {
    assert_eq!(ReadinessState::Ready.http_status(), 200);
    assert_eq!(ReadinessState::Draining.http_status(), 404);
    assert_eq!(ReadinessState::NotReady.http_status(), 503);
    assert_eq!(ReadinessState::Maintenance.http_status(), 503);
}

#[test]
fn reason_values_are_the_seam_values() {
    for (i, r) in ReasonCode::ALL.iter().enumerate() {
        assert_eq!(usize::from(r.code()), i, "{r}");
    }
    let transient: Vec<ReasonCode> = ReasonCode::ALL
        .into_iter()
        .filter(|r| r.is_transient())
        .collect();
    assert_eq!(
        transient,
        [
            ReasonCode::MetadataUnreachable,
            ReasonCode::TransportCapacityUnavailable,
            ReasonCode::RdmaUnreachable
        ]
    );
}

#[test]
fn a_member_starts_not_ready_and_rises_after_three_good_evaluations() {
    let _ = risen(&Fake::good());
}

/// §3.11.1: a transient reason falls only on the second consecutive bad evaluation, and rises on the third good one.
#[test]
fn metadata_unreachable_falls_on_the_second_bad_evaluation() {
    let f = Fake::good();
    let mut e = risen(&f);
    f.metadata.set(Err(ReasonCode::MetadataUnreachable));
    let first = e.evaluate(&f, 10);
    assert_eq!(
        (first.state, first.reason, first.http_status()),
        (ReadinessState::Ready, ReasonCode::Ok, 200),
        "one bad evaluation never flips readiness"
    );
    let second = e.evaluate(&f, 11);
    assert_eq!(
        (second.state, second.reason, second.http_status()),
        (
            ReadinessState::NotReady,
            ReasonCode::MetadataUnreachable,
            503
        )
    );
    f.metadata.set(Ok(()));
    for t in 12..14 {
        assert_eq!(e.evaluate(&f, t).state, ReadinessState::NotReady);
    }
    assert_eq!(e.evaluate(&f, 14).state, ReadinessState::Ready);
}

/// A single bad evaluation between good ones resets the count: two bad ones must be consecutive.
#[test]
fn alternating_transient_faults_never_fall() {
    let f = Fake::good();
    let mut e = risen(&f);
    for t in 0..6 {
        f.metadata.set(if t % 2 == 0 {
            Err(ReasonCode::MetadataUnreachable)
        } else {
            Ok(())
        });
        assert_eq!(e.evaluate(&f, t).state, ReadinessState::Ready);
    }
}

/// §3.11.1: authority failures switch at once, and the member must rise again after them.
#[test]
fn fail_closed_reasons_switch_at_once() {
    for reason in [
        ReasonCode::AuthorityInvalid,
        ReasonCode::AdmissionExpired,
        ReasonCode::ClockUntrusted,
    ] {
        let f = Fake::good();
        let mut e = risen(&f);
        if reason == ReasonCode::ClockUntrusted {
            f.clock.set(Err(reason));
        } else {
            f.authority.set(Err(reason));
        }
        let r = e.evaluate(&f, 20);
        assert_eq!(
            (r.state, r.reason, r.http_status()),
            (ReadinessState::NotReady, reason, 503)
        );
        f.clock.set(Ok(()));
        f.authority.set(Ok(()));
        assert_eq!(e.evaluate(&f, 21).state, ReadinessState::NotReady);
        assert_eq!(e.evaluate(&f, 22).state, ReadinessState::NotReady);
        assert_eq!(e.evaluate(&f, 23).state, ReadinessState::Ready);
    }
}

/// INV-NET-11: an empty node (no endpoint) is never pool-ready, however long it runs.
#[test]
fn an_empty_node_is_never_ready() {
    let f = Fake::good();
    f.endpoints.set(Err(ReasonCode::NotAssigned));
    let mut e = evaluator();
    for t in 0..10 {
        let r = e.evaluate(&f, t);
        assert_eq!(
            (r.state, r.reason, r.http_status()),
            (ReadinessState::NotReady, ReasonCode::NotAssigned, 503)
        );
    }
}

#[test]
fn a_drain_answers_404_and_a_fail_closed_reason_wins_over_it() {
    let f = Fake::good();
    let mut e = risen(&f);
    f.drain.set(true);
    let r = e.evaluate(&f, 30);
    assert_eq!(
        (r.state, r.reason, r.http_status()),
        (ReadinessState::Draining, ReasonCode::Draining, 404)
    );
    f.authority.set(Err(ReasonCode::AuthorityInvalid));
    assert_eq!(e.evaluate(&f, 31).http_status(), 503);
}

#[test]
fn the_body_is_the_seam_example_and_bounded() {
    let f = Fake::good();
    let e = risen(&f);
    let mut e = e;
    let r = e.evaluate(&f, 1_793_404_800_000);
    assert_eq!(
        r.to_json(),
        "{\"v\":1,\"member\":\"m_a1\",\"pool\":\"p_5be0c1\",\"state\":\"ready\",\"weight_pct\":100,\
         \"service_generation\":\"42\",\"config_generation\":\"17\",\"reason\":\"ok\",\"evaluated_at_ms\":1793404800000}"
    );
    // the largest body: two 32-byte tokens, the longest reason, u64::MAX everywhere
    let big = ReadinessReport {
        v: BODY_VERSION,
        member: tok(&"m".repeat(32)),
        pool: tok(&"p".repeat(32)),
        state: ReadinessState::Maintenance,
        weight_pct: 100,
        service_generation: InstanceGeneration::new(u64::MAX).unwrap(),
        config_generation: ConfigGeneration::new(u64::MAX).unwrap(),
        reason: ReasonCode::TransportCapacityUnavailable,
        evaluated_at_ms: u64::MAX,
    };
    assert!(big.to_json().len() <= MAX_BODY, "{}", big.to_json().len());
}

#[test]
fn another_pool_is_not_assigned() {
    let f = Fake::good();
    let mut e = risen(&f);
    let r = e.evaluate(&f, 40).not_assigned(tok("p_other"));
    assert_eq!(
        (r.pool.as_str(), r.state, r.reason, r.http_status()),
        (
            "p_other",
            ReadinessState::NotReady,
            ReasonCode::NotAssigned,
            503
        )
    );
}

#[test]
fn routing_takes_only_get_of_one_pool() {
    assert_eq!(
        route("GET /readiness/v1/pools/p_5be0c1 HTTP/1.1"),
        ReadinessRequest::Pool(tok("p_5be0c1"))
    );
    for bad in [
        "POST /readiness/v1/pools/p_5be0c1 HTTP/1.1",
        "HEAD /readiness/v1/pools/p_5be0c1 HTTP/1.1",
        "GET /readiness/v1/pools/p_5be0c1 HTTP/1.0",
        "GET /readiness/v1/pools/ HTTP/1.1",
        "GET /readiness/v1/pools/p_5be0c1/x HTTP/1.1",
        "GET /readiness/v1/pools/p_5be0c1?x=1 HTTP/1.1",
        "GET /readiness/v1/pools/P_UPPER HTTP/1.1",
        "GET /v1/health HTTP/1.1",
        "GET  /readiness/v1/pools/p_5be0c1 HTTP/1.1",
        "GET /readiness/v1/pools/p_5be0c1 HTTP/1.1 extra",
        "",
    ] {
        assert_eq!(route(bad), ReadinessRequest::Bad, "{bad:?}");
    }
}
