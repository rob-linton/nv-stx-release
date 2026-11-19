//! WP-D2-04 task 7 (SEAM-16 §3.25, SEAM-25 §9 DEV-2): the broker's plugin-work counters, sealed and inspected with
//! metering disabled.
#![allow(clippy::unwrap_used, clippy::expect_used)] // unit tests; SEAM-01 §3.11

use nv_stx_billing::evidence::{self, Body, CounterCheckpoint};
use nv_stx_billing::producer::ProducerMeteringState;

use super::*;

const NS: [u8; 16] = [0x4E; 16];
const OTHER_NS: [u8; 16] = [0x4F; 16];
const BINDING: [u8; 16] = [0xB1; 16];

fn meters() -> PluginMeters {
    PluginMeters::new(
        ProducerId::from_bytes([0x3C; 16]).unwrap(),
        2,
        ProducerEpoch {
            boot_seq: 7,
            boot_nonce: 0x0102_0304,
        },
        false,
    )
    .unwrap()
}

fn charge() -> InvocationCharge {
    InvocationCharge {
        bucket: Some(BucketId::from_bytes([0xBB; 16]).unwrap()),
        principal: Some(PrincipalId::from_bytes([0x9A; 16]).unwrap()),
    }
}

fn series(ns: [u8; 16]) -> PluginSeries {
    PluginSeries::of(Some(ns), BINDING, 3, &charge()).unwrap()
}

/// What the broker observed: `output` staged bytes and `egress` sent bytes.
fn observed(output: u64, egress: u64) -> InvocationUsage {
    InvocationUsage {
        cpu_ms: 0,
        output_bytes: output,
        egress_bytes: egress,
    }
}

/// Every part of `c`, decoded back through `evidence::decode`.
fn decoded(c: &SealedCheckpoint) -> Vec<CounterCheckpoint> {
    c.parts
        .iter()
        .map(|p| match evidence::decode(p).unwrap().body {
            Some(Body::Counter(k)) => k,
            other => panic!("not a counter checkpoint: {other:?}"),
        })
        .collect()
}

/// (a) N invocations make one sealed checkpoint for their namespace, an `ExtensionHost` checkpoint whose series carry
/// invocations = N and the summed broker-observed bytes, each keyed by bucket, principal, binding and generation.
#[test]
fn n_invocations_seal_one_checkpoint_with_their_counts_and_bytes() {
    let m = meters();
    let s = series(NS);
    let n = 5u64;
    for i in 1..=n {
        m.record(&s, observed(100 * i, 10 * i));
    }
    let sealed = m.cut(false, true);
    assert_eq!(sealed.len(), 1, "one namespace, one checkpoint");
    let c = &sealed[0];
    assert_eq!(c.namespace, s.namespace);
    assert_eq!(c.seq, 1);
    assert!(!c.r#final);
    let parts = decoded(c);
    assert_eq!(parts.len(), 1);
    let k = &parts[0];
    assert_eq!(
        k.producer_kind,
        u32::from(ProducerKind::ExtensionHost.code())
    );
    assert_eq!(k.producer_index, 2);
    assert_eq!(k.producer_id, vec![0x3C; 16]);
    assert_eq!(k.topology_generation, TOPOLOGY_GENERATION);
    assert_eq!(k.time_quality, TIME_UNQUALIFIED);
    let by_meter: Vec<(u32, u64, u64)> = k
        .series
        .iter()
        .map(|d| (d.meter_ordinal, d.delta, d.cumulative))
        .collect();
    // cpu_ms is 0 (not measured yet): no series, never a zero row
    assert_eq!(
        by_meter,
        [
            (0x0030, n, n),
            (0x0032, 100 * (1 + 2 + 3 + 4 + 5), 1500),
            (0x0033, 10 * (1 + 2 + 3 + 4 + 5), 150),
        ]
    );
    for d in &k.series {
        assert_eq!(d.bucket_id, vec![0xBB; 16]);
        assert_eq!(d.principal_id, vec![0x9A; 16]);
        assert_eq!(d.binding_id, BINDING.to_vec());
        assert_eq!(d.binding_generation, 3);
    }
    // the next period with no invocation seals nothing (B4)
    assert!(m.cut(false, true).is_empty());
    // a later invocation: seq 2, and the delta is the new count only
    m.record(&s, observed(0, 0));
    let next = m.cut(false, true);
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].seq, 2);
    let k = &decoded(&next[0])[0];
    assert_eq!(
        k.series
            .iter()
            .map(|d| (d.meter_ordinal, d.delta, d.cumulative))
            .collect::<Vec<_>>(),
        [(0x0030, 1, n + 1)]
    );
}

/// (b) Metering disabled (the only mode): every sealed checkpoint is released unappended at its seal, so nothing is
/// left pending and the producer stays `Normal` however many periods pass; the final drain too, and an invocation
/// after it is not counted.
#[test]
fn with_metering_disabled_every_sealed_checkpoint_is_discarded_not_kept() {
    let m = meters();
    let a = series(NS);
    let b = series(OTHER_NS);
    // more periods than MAX_UNACKED_CHECKPOINTS: a kept checkpoint would stop billable admission
    for _ in 0..(nv_stx_billing::producer::MAX_UNACKED_CHECKPOINTS + 2) {
        m.record(&a, observed(1, 1));
        m.record(&b, observed(0, 0));
        let sealed = m.cut(false, true);
        assert_eq!(sealed.len(), 2, "both namespaces sealed");
        for c in &sealed {
            assert!(c.byte_len() > 0, "the checkpoint was built");
            assert!(
                m.counters().unappended(c.namespace).is_empty(),
                "released at its seal: no append path keeps it"
            );
            assert_eq!(
                m.counters().state(c.namespace),
                ProducerMeteringState::Normal
            );
        }
    }
    let last = m.drain();
    assert_eq!(last.len(), 2, "final seals every namespace seen");
    assert!(last.iter().all(|c| c.r#final));
    assert!(m.counters().unappended(a.namespace).is_empty());
    assert!(m.counters().unappended(b.namespace).is_empty());
    // after the final seal nothing more is counted, and a second drain seals nothing
    let before = m.counters().series();
    m.record(&a, observed(5, 5));
    assert_eq!(m.counters().series(), before);
    assert!(m.drain().is_empty());
}

/// (c) A worker's own usage figure never reaches the counters: the counted values are what the broker observed, and a
/// series is keyed only from the broker's worker key and charge. DENY: a key with no namespace, no binding or
/// generation 0 (a development key) has no series and counts nothing.
#[test]
fn only_broker_observed_usage_is_counted() {
    let m = meters();
    let s = series(NS);
    // the worker claims a huge usage (its metrics, its self-report): the broker records only what it observed
    let worker_claimed_output = 1_000_000u64;
    let broker_observed = observed(12, 0);
    assert_ne!(broker_observed.output_bytes(), worker_claimed_output);
    m.record(&s, broker_observed);
    let k = &decoded(&m.cut(false, true)[0])[0];
    let output: Vec<u64> = k
        .series
        .iter()
        .filter(|d| d.meter_ordinal == 0x0032)
        .map(|d| d.delta)
        .collect();
    assert_eq!(output, [12]);
    assert!(
        k.series.iter().all(|d| d.delta != worker_claimed_output),
        "no worker figure in any series"
    );
    // DENY: no series without the broker's own key
    let c = charge();
    assert_eq!(PluginSeries::of(None, BINDING, 3, &c), None);
    assert_eq!(PluginSeries::of(Some(NS), [0; 16], 3, &c), None);
    assert_eq!(PluginSeries::of(Some(NS), BINDING, 0, &c), None);
    // no principal charged: Anonymous, never a worker-named one
    let anon = PluginSeries::of(Some(NS), BINDING, 3, &InvocationCharge::default()).unwrap();
    assert_eq!(anon.principal, PrincipalRef::Anonymous);
    assert_eq!(anon.bucket, None);
}
