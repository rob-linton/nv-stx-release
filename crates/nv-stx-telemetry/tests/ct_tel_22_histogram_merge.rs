//! CT-TEL-22 (SEAM-18 §10, INV-TEL-17): histogram aggregation across producers equals the histogram of the union;
//! no averaged percentiles in any API.
//!
//! The oracle is the union itself: every producer's samples recorded into one histogram. The values are exact in
//! binary floating point (multiples of 1/1024 below 2^20), so the sums compare exactly whatever the order of
//! addition. The percentile check shows why averaging is wrong: the mean of the producers' p99 bounds is not the
//! union's p99 bound, and only the merge gives the union's.
#![allow(clippy::unwrap_used, clippy::float_cmp, clippy::cast_precision_loss)]

use nv_stx_telemetry::metric::{Histogram, HistogramSet, IncompatibleSets};

/// A deterministic sample stream: `n` values in [0, 2048) seconds, multiples of 1/1024.
fn samples(seed: u64, n: usize) -> Vec<f64> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            // spread over many decades so every bucket of latency_v1 is reached
            let decade = (x >> 60) as i32 - 6; // -6..=9
            let mantissa = ((x >> 40) & 0x3FF) as f64 / 1024.0;
            (mantissa * 2f64.powi(decade)).clamp(0.0, 2047.0)
        })
        .map(|v| (v * 1024.0).round() / 1024.0)
        .collect()
}

fn histogram(set: HistogramSet, values: &[f64]) -> Histogram {
    let mut h = Histogram::new(set);
    for v in values {
        h.record(*v);
    }
    h
}

#[test]
fn ct_tel_22_merged_producers_equal_the_union() {
    for set in [
        HistogramSet::LatencyV1,
        HistogramSet::AgeV1,
        HistogramSet::CountV1,
    ] {
        let producers: Vec<Vec<f64>> = (1..=5).map(|p| samples(p, 200 * p as usize)).collect();
        let mut merged = Histogram::new(set);
        for p in &producers {
            merged.merge(&histogram(set, p)).unwrap();
        }
        let union: Vec<f64> = producers.concat();
        let expected = histogram(set, &union);
        assert_eq!(merged, expected, "{}", set.name());
        assert_eq!(merged.count(), union.len() as u64);
        assert_eq!(*merged.cumulative().last().unwrap(), merged.count());
        for q in [0.5, 0.9, 0.99, 1.0] {
            assert_eq!(
                merged.quantile_bound(q),
                expected.quantile_bound(q),
                "{} q={q}",
                set.name()
            );
        }
    }
}

#[test]
fn ct_tel_22_merge_order_does_not_matter() {
    let set = HistogramSet::LatencyV1;
    let a = histogram(set, &samples(7, 300));
    let b = histogram(set, &samples(8, 500));
    let mut ab = a.clone();
    ab.merge(&b).unwrap();
    let mut ba = b.clone();
    ba.merge(&a).unwrap();
    assert_eq!(ab, ba);
}

#[test]
fn ct_tel_22_incompatible_boundaries_are_never_merged() {
    let mut lat = histogram(HistogramSet::LatencyV1, &[0.001, 0.5]);
    let before = lat.clone();
    let age = histogram(HistogramSet::AgeV1, &[0.1]);
    assert_eq!(
        lat.merge(&age),
        Err(IncompatibleSets {
            ours: HistogramSet::LatencyV1,
            theirs: HistogramSet::AgeV1
        })
    );
    assert_eq!(lat, before, "a refused merge changes nothing");
}

#[test]
fn ct_tel_22_averaged_percentiles_are_not_the_union_percentile() {
    // Node A: 99 fast requests and 1 slow one; node B: 100 slow ones. Averaging the per-node p99 bounds gives
    // neither node's truth nor the fleet's; the merged histogram gives the fleet's.
    let set = HistogramSet::LatencyV1;
    let mut a = vec![0.001; 99];
    a.push(5.0);
    let b = vec![5.0; 100];
    let (ha, hb) = (histogram(set, &a), histogram(set, &b));
    let averaged = (ha.quantile_bound(0.5).unwrap() + hb.quantile_bound(0.5).unwrap()) / 2.0;
    let mut fleet = ha.clone();
    fleet.merge(&hb).unwrap();
    let union = histogram(set, &[a, b].concat());
    assert_eq!(fleet.quantile_bound(0.5), union.quantile_bound(0.5));
    assert_ne!(Some(averaged), union.quantile_bound(0.5));
    // A bound is a registered boundary (or +Inf), never an interpolated or averaged value.
    let p = fleet.quantile_bound(0.99).unwrap();
    assert!(set.bounds().contains(&p) || p.is_infinite());
}

#[test]
fn ct_tel_22_values_land_in_their_le_bucket() {
    let set = HistogramSet::SizeV1;
    assert_eq!(
        set.bucket_of(4096.0),
        0,
        "a value on a bound is in that bound's bucket"
    );
    assert_eq!(set.bucket_of(4097.0), 1);
    assert_eq!(set.bucket_of(1e30), set.buckets() - 1, "+Inf");
    assert_eq!(set.bucket_of(f64::NAN), set.buckets() - 1);
    assert!(Histogram::new(set).quantile_bound(0.5).is_none());
    assert!(histogram(set, &[1.0]).quantile_bound(0.0).is_none());
}
