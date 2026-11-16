// Copyright 2018 TiKV Project Authors. Licensed under Apache-2.0.

use std::time::Duration;
use std::time::Instant;

use prometheus::register_histogram;
use prometheus::register_histogram_vec;
use prometheus::register_int_counter_vec;
use prometheus::Histogram;
use prometheus::HistogramVec;
use prometheus::IntCounterVec;

use crate::Result;

pub struct RequestStats {
    start: Instant,
    cmd: &'static str,
    duration: &'static HistogramVec,
    failed_duration: &'static HistogramVec,
    failed_counter: &'static IntCounterVec,
}

impl RequestStats {
    pub fn new(
        cmd: &'static str,
        duration: &'static HistogramVec,
        counter: &'static IntCounterVec,
        failed_duration: &'static HistogramVec,
        failed_counter: &'static IntCounterVec,
    ) -> Self {
        counter.with_label_values(&[cmd]).inc();
        RequestStats {
            start: Instant::now(),
            cmd,
            duration,
            failed_duration,
            failed_counter,
        }
    }

    pub fn done<R>(&self, r: Result<R>) -> Result<R> {
        if r.is_ok() {
            self.duration
                .with_label_values(&[self.cmd])
                .observe(duration_to_sec(self.start.elapsed()));
        } else {
            self.failed_duration
                .with_label_values(&[self.cmd])
                .observe(duration_to_sec(self.start.elapsed()));
            self.failed_counter.with_label_values(&[self.cmd]).inc();
        }
        r
    }
}

pub fn tikv_stats(cmd: &'static str) -> RequestStats {
    RequestStats::new(
        cmd,
        &TIKV_REQUEST_DURATION_HISTOGRAM_VEC,
        &TIKV_REQUEST_COUNTER_VEC,
        &TIKV_FAILED_REQUEST_DURATION_HISTOGRAM_VEC,
        &TIKV_FAILED_REQUEST_COUNTER_VEC,
    )
}

pub fn pd_stats(cmd: &'static str) -> RequestStats {
    RequestStats::new(
        cmd,
        &PD_REQUEST_DURATION_HISTOGRAM_VEC,
        &PD_REQUEST_COUNTER_VEC,
        &PD_FAILED_REQUEST_DURATION_HISTOGRAM_VEC,
        &PD_FAILED_REQUEST_COUNTER_VEC,
    )
}

/// nv-stx patch 0009 (S6.28 q126 M1, measurement only): one PD timestamp request at `site` (the client call that asked
/// for it), counted with the asking thread's name (trailing digits and separators dropped, at most 32 characters, so the
/// label set stays small). Counted per call: a retried call counts once here and once per attempt in
/// `pd_request_total{type="get_timestamp"}`, so the difference is the retries plus any path no site covers.
pub fn tso_site(site: &'static str) {
    let t = std::thread::current();
    let name = t
        .name()
        .unwrap_or("unnamed")
        .trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '-' | '_' | '#' | ' '));
    let class: String = if name.is_empty() { "unnamed" } else { name }
        .chars()
        .take(32)
        .collect();
    PD_TSO_SITE_COUNTER_VEC
        .with_label_values(&[site, class.as_str()])
        .inc();
}

#[allow(dead_code)]
pub fn observe_tso_batch(batch_size: usize) {
    PD_TSO_BATCH_SIZE_HISTOGRAM.observe(batch_size as f64);
}

lazy_static::lazy_static! {
    static ref TIKV_REQUEST_DURATION_HISTOGRAM_VEC: HistogramVec = register_histogram_vec!(
        "tikv_request_duration_seconds",
        "Bucketed histogram of TiKV requests duration",
        &["type"]
    )
    .unwrap();
    static ref TIKV_REQUEST_COUNTER_VEC: IntCounterVec = register_int_counter_vec!(
        "tikv_request_total",
        "Total number of requests sent to TiKV",
        &["type"]
    )
    .unwrap();
    static ref TIKV_FAILED_REQUEST_DURATION_HISTOGRAM_VEC: HistogramVec = register_histogram_vec!(
        "tikv_failed_request_duration_seconds",
        "Bucketed histogram of failed TiKV requests duration",
        &["type"]
    )
    .unwrap();
    static ref TIKV_FAILED_REQUEST_COUNTER_VEC: IntCounterVec = register_int_counter_vec!(
        "tikv_failed_request_total",
        "Total number of failed requests sent to TiKV",
        &["type"]
    )
    .unwrap();
    static ref PD_REQUEST_DURATION_HISTOGRAM_VEC: HistogramVec = register_histogram_vec!(
        "pd_request_duration_seconds",
        "Bucketed histogram of PD requests duration",
        &["type"]
    )
    .unwrap();
    static ref PD_REQUEST_COUNTER_VEC: IntCounterVec = register_int_counter_vec!(
        "pd_request_total",
        "Total number of requests sent to PD",
        &["type"]
    )
    .unwrap();
    static ref PD_FAILED_REQUEST_DURATION_HISTOGRAM_VEC: HistogramVec = register_histogram_vec!(
        "pd_failed_request_duration_seconds",
        "Bucketed histogram of failed PD requests duration",
        &["type"]
    )
    .unwrap();
    static ref PD_FAILED_REQUEST_COUNTER_VEC: IntCounterVec = register_int_counter_vec!(
        "pd_failed_request_total",
        "Total number of failed requests sent to PD",
        &["type"]
    )
    .unwrap();
    static ref PD_TSO_SITE_COUNTER_VEC: IntCounterVec = register_int_counter_vec!(
        "pd_tso_site_total",
        "PD timestamp requests by client call site and asking thread (nv-stx patch 0009)",
        &["site", "thread"]
    )
    .unwrap();
    static ref PD_TSO_BATCH_SIZE_HISTOGRAM: Histogram = register_histogram!(
        "pd_tso_batch_size",
        "Bucketed histogram of TSO request batch size"
    )
    .unwrap();
}

/// Convert Duration to seconds.
#[inline]
fn duration_to_sec(d: Duration) -> f64 {
    let nanos = f64::from(d.subsec_nanos());
    // In most cases, we can't have so large Duration, so here just panic if overflow now.
    d.as_secs() as f64 + (nanos / 1_000_000_000.0)
}

#[cfg(test)]
mod nvstx_tso_site_tests {
    // nv-stx patch 0009: the counter lands in the process-default registry under the label names the embedding
    // process reads (site, thread), with the thread's trailing digits and separators dropped
    fn count(site: &str, thread: &str) -> u64 {
        prometheus::gather()
            .iter()
            .filter(|f| f.get_name() == "pd_tso_site_total")
            .flat_map(|f| f.get_metric().iter())
            .filter(|m| {
                let l = |n: &str| {
                    m.get_label()
                        .iter()
                        .find(|x| x.get_name() == n)
                        .map(|x| x.get_value().to_owned())
                };
                l("site").as_deref() == Some(site) && l("thread").as_deref() == Some(thread)
            })
            .map(|m| m.get_counter().get_value() as u64)
            .sum()
    }

    #[test]
    fn a_site_counts_per_call_under_the_asking_threads_class() {
        std::thread::Builder::new()
            .name("bench-publish-12".into())
            .spawn(|| {
                super::tso_site("nvstx_test_site");
                super::tso_site("nvstx_test_site");
            })
            .unwrap()
            .join()
            .unwrap();
        std::thread::Builder::new()
            .name("4242".into())
            .spawn(|| super::tso_site("nvstx_test_site"))
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(count("nvstx_test_site", "bench-publish"), 2);
        assert_eq!(count("nvstx_test_site", "unnamed"), 1);
    }
}
