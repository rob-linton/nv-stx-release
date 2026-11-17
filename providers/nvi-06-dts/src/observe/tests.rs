//! The reader keeps only counter families, within the caps; the observer measures the real cadence, counts a decrease
//! as a reset, and reports a failed read as unavailable with its reason, never as zeros.

use super::*;

const TEXT: &str = "\
# HELP fixture_rx_total fixture counter (no vendor fact: a test fixture)
# TYPE fixture_rx_total counter
fixture_rx_total{port=\"p0\"} 10
fixture_rx_total{port=\"p1\",note=\"a}b \\\"q\\\"\"} 20 1700000000000
# TYPE fixture_errors counter
fixture_errors_total 3
# TYPE fixture_temp gauge
fixture_temp 41.5
fixture_untyped 7
fixture_rx_total{port=\"p2\"} NaN
";

#[test]
fn only_counter_families_are_read() {
    let s = counters(TEXT, &Families::Declared);
    assert_eq!(
        s.keys().map(String::as_str).collect::<Vec<_>>(),
        ["fixture_errors", "fixture_rx_total"]
    );
    let rx = &s["fixture_rx_total"];
    assert_eq!(rx.len(), 2, "the NaN sample is not a reading");
    assert_eq!(rx["{port=\"p0\"}"], 10.0);
    assert_eq!(rx["{port=\"p1\",note=\"a}b \\\"q\\\"\"}"], 20.0);
    // the OpenMetrics `_total` sample belongs to its family
    assert_eq!(s["fixture_errors"][""], 3.0);
    // a configured list reads only its members
    let only = counters(TEXT, &Families::Only(vec!["fixture_errors".to_owned()]));
    assert_eq!(only.keys().collect::<Vec<_>>(), ["fixture_errors"]);
}

#[test]
fn the_caps_hold() {
    let mut text = String::new();
    for i in 0..(MAX_FAMILIES + 10) {
        text.push_str(&format!("# TYPE f{i} counter\nf{i} 1\n"));
    }
    assert_eq!(counters(&text, &Families::Declared).len(), MAX_FAMILIES);
    let mut many = String::from("# TYPE big counter\n");
    for i in 0..(MAX_SERIES + 100) {
        many.push_str(&format!("big{{i=\"{i}\"}} 1\n"));
    }
    assert_eq!(
        counters(&many, &Families::Declared)["big"].len(),
        MAX_SERIES
    );
    let long = format!(
        "# TYPE x counter\nx{{l=\"{}\"}} 1\n",
        "a".repeat(MAX_LABELS)
    );
    assert!(counters(&long, &Families::Declared)["x"].is_empty());
}

fn text(rx0: u64, rx1: u64) -> String {
    format!(
        "# TYPE rx counter\nrx{{p=\"0\"}} {rx0}\nrx{{p=\"1\"}} {rx1}\n# TYPE quiet counter\nquiet 5\n"
    )
}

#[test]
fn cadence_resets_and_update_intervals_are_measured() {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let mut o = Observer::new(
        "nvi-06-dts",
        Duration::from_secs(10),
        Families::Only(vec![
            "rx".to_owned(),
            "quiet".to_owned(),
            "absent".to_owned(),
        ]),
    );
    assert!(o.report(at(0)).is_none(), "nothing before the first read");
    o.record(at(0), at(5), Ok(&text(100, 200)));
    o.record(at(10_000), at(10_004), Ok(&text(150, 200)));
    // p0 went down: a reset, counted once
    o.record(at(20_500), at(20_510), Ok(&text(7, 210)));
    let r = o.report(at(21_000)).unwrap();
    assert_eq!(r.integration, "nvi-06-dts");
    assert_eq!(r.declared_cadence_ms, 10_000);
    assert_eq!(r.measured_cadence_ms, Some(10_500));
    assert_eq!(r.last_success_age_ms, Some(490));
    assert_eq!((r.reads_ok, r.reads_failed, r.counter_resets), (3, 0, 1));
    let Observation::Observed { families, missing } = &r.latest else {
        panic!("observed: {r:?}");
    };
    assert_eq!(missing, &["absent".to_owned()]);
    let rx = families.iter().find(|f| f.name == "rx").unwrap();
    assert_eq!(
        (rx.series, rx.resets, rx.update_interval_ms),
        (2, 1, Some(10_500))
    );
    // a family that never changes has no measured update interval
    let quiet = families.iter().find(|f| f.name == "quiet").unwrap();
    assert_eq!((quiet.resets, quiet.update_interval_ms), (0, None));
    r.encode().unwrap();
}

#[test]
fn a_failed_read_is_unavailable_never_zero() {
    let t0 = Instant::now();
    let mut o = Observer::new("nvi-06-dts", Duration::from_secs(10), Families::Declared);
    o.record(
        t0,
        t0,
        Err(&FetchError::Connect(std::io::ErrorKind::ConnectionRefused)),
    );
    let r = o.report(t0).unwrap();
    assert_eq!(
        r.latest,
        Observation::Unavailable {
            reason: "connect: connection refused".to_owned()
        }
    );
    assert_eq!((r.reads_ok, r.reads_failed), (0, 1));
    assert_eq!(r.last_success_age_ms, None);
    assert_eq!(r.measured_cadence_ms, None);
    // a later success keeps the earlier failure counted
    o.record(t0, t0, Ok(&text(1, 1)));
    let r = o.report(t0).unwrap();
    assert_eq!((r.reads_ok, r.reads_failed), (1, 1));
    assert!(matches!(r.latest, Observation::Observed { .. }));
}
