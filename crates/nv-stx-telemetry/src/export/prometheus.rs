//! The Prometheus text exposition format 0.0.4 for ONE export scope (SEAM-18 §3.11, §3.29; owner rulings S422-R6,
//! S422-R0). The published mapping is `schemas/telemetry/prometheus-mapping.v1.toml` (`prometheus-mapping.v1.yaml` in
//! the seam document); `tests/ct_tel_20_prometheus_mapping.rs` checks this renderer against it.
//!
//! - Names are the registry names unchanged. Counters keep their `_total` name.
//! - Each family renders `# HELP` (the registry basis) and `# TYPE`; a histogram renders cumulative `_bucket{le=…}`
//!   lines ending in `+Inf`, then `_sum` and `_count`; an `info` metric renders as a gauge of value 1.
//! - Label keys render in the registry row's order whatever the sample's order, `le` last on a bucket line.
//! - Label values are escaped (`\\`, `\"`, `\n`); HELP text escapes `\\` and `\n`.
//! - A sample of another scope, or a metric the registry does not export in this scope's class, is refused: the whole
//!   render fails and nothing of it is returned, so a foreign series can never leave in this scope's text.

use crate::metric::{MetricDesc, MetricType, ScopeClass};

/// The one scope an exposition is rendered for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportScope {
    /// The system scope of a node (S1).
    System,
    /// Opaque frontend series (S0).
    Opaque,
    /// One namespace's private series (S2), by its canonical ID text.
    Namespace(String),
}

impl ExportScope {
    /// The registry scope class.
    pub fn class(&self) -> ScopeClass {
        match self {
            Self::System => ScopeClass::System,
            Self::Opaque => ScopeClass::Opaque,
            Self::Namespace(_) => ScopeClass::Namespace,
        }
    }
}

/// A counter or gauge value.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Number {
    /// An exact integer (bytes, counts).
    U64(u64),
    /// A float (seconds, ratios).
    F64(f64),
}

/// A sample's value; its kind must match the registry type.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// A counter.
    Counter(Number),
    /// A gauge.
    Gauge(Number),
    /// An `info` metric (renders 1).
    Info,
    /// A histogram: one non-cumulative count per registered bound (the last for `+Inf`), and the sum.
    Histogram {
        /// Per-bucket counts, as many as the registered bounds.
        buckets: Vec<u64>,
        /// The sum of observations.
        sum: f64,
    },
}

/// One series' sample.
#[derive(Clone, Debug, PartialEq)]
pub struct Sample {
    /// The scope the sample belongs to.
    pub scope: ExportScope,
    /// Labels (keys declared on the metric's row, each at most once; never `le`). They render in the row's order.
    pub labels: Vec<(&'static str, String)>,
    /// The value.
    pub value: Value,
}

/// A registered metric and its samples.
#[derive(Clone, Debug, PartialEq)]
pub struct Family {
    /// The registry descriptor.
    pub desc: &'static MetricDesc,
    /// Its samples.
    pub samples: Vec<Sample>,
}

/// Why nothing was rendered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RenderError {
    /// The registry does not export the metric in this scope's class.
    ScopeNotExported {
        /// The metric.
        metric: &'static str,
    },
    /// A sample of another scope (refused, never rendered).
    ForeignScope {
        /// The metric.
        metric: &'static str,
    },
    /// A label key the metric's row does not declare.
    UndeclaredLabel {
        /// The metric.
        metric: &'static str,
        /// The key.
        key: &'static str,
    },
    /// A label key a sample carries twice.
    DuplicateLabel {
        /// The metric.
        metric: &'static str,
        /// The key.
        key: &'static str,
    },
    /// The value's kind is not the registry type.
    WrongValue {
        /// The metric.
        metric: &'static str,
    },
    /// A histogram sample's bucket count is not the registered set's.
    BucketCount {
        /// The metric.
        metric: &'static str,
    },
}

fn fmt_f64(x: f64) -> String {
    if x.is_nan() {
        "NaN".to_owned()
    } else if x.is_infinite() {
        if x > 0.0 { "+Inf" } else { "-Inf" }.to_owned()
    } else {
        format!("{x}")
    }
}

fn fmt_number(n: Number) -> String {
    match n {
        Number::U64(v) => v.to_string(),
        Number::F64(v) => fmt_f64(v),
    }
}

fn escape_label(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn escape_help(v: &str) -> String {
    v.replace('\\', "\\\\").replace('\n', "\\n")
}

/// The label block of a sample of `d`: keys in the registry row's order (a key the sample lacks is left out), then `le`.
fn label_block(d: &MetricDesc, labels: &[(&'static str, String)], le: Option<&str>) -> String {
    let mut parts: Vec<String> = d
        .labels
        .iter()
        .filter_map(|l| labels.iter().find(|(k, _)| *k == l.key))
        .map(|(k, v)| format!("{k}=\"{}\"", escape_label(v)))
        .collect();
    if let Some(le) = le {
        parts.push(format!("le=\"{le}\""));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("{{{}}}", parts.join(","))
    }
}

/// The scope and row checks every family passes before anything of it is rendered; `export::otlp` applies the same
/// checks for the system scope.
pub(super) fn check(scope: &ExportScope, f: &Family) -> Result<(), RenderError> {
    let d = f.desc;
    if !d.allows(scope.class()) {
        return Err(RenderError::ScopeNotExported { metric: d.name });
    }
    for s in &f.samples {
        // SEAM-18 INV-TEL-09: an exposition carries one scope; a sample of any other scope is refused, never rendered.
        if s.scope != *scope {
            return Err(RenderError::ForeignScope { metric: d.name });
        }
        if let Some((k, _)) = s.labels.iter().find(|(k, _)| d.label(k).is_none()) {
            return Err(RenderError::UndeclaredLabel {
                metric: d.name,
                key: k,
            });
        }
        // Registry-order rendering keeps one value per key, so a second value of a key is refused, never dropped.
        if let Some(k) = s.labels.iter().enumerate().find_map(|(i, (k, _))| {
            s.labels
                .iter()
                .skip(i.saturating_add(1))
                .any(|(o, _)| o == k)
                .then_some(*k)
        }) {
            return Err(RenderError::DuplicateLabel {
                metric: d.name,
                key: k,
            });
        }
        let kind_ok = matches!(
            (d.ty, &s.value),
            (MetricType::Counter, Value::Counter(_))
                | (MetricType::Gauge, Value::Gauge(_))
                | (MetricType::Info, Value::Info)
                | (MetricType::Histogram, Value::Histogram { .. })
        );
        if !kind_ok {
            return Err(RenderError::WrongValue { metric: d.name });
        }
        if let Value::Histogram { buckets, .. } = &s.value
            && buckets.len() != d.buckets.len()
        {
            return Err(RenderError::BucketCount { metric: d.name });
        }
    }
    Ok(())
}

/// Renders `families` for `scope` as text exposition format 0.0.4.
///
/// # Errors
/// [`RenderError`] for the first family or sample that does not belong in this scope or does not match its row; the
/// render is then refused as a whole.
pub fn render(scope: &ExportScope, families: &[Family]) -> Result<String, RenderError> {
    for f in families {
        check(scope, f)?;
    }
    let mut out = String::new();
    for f in families {
        let d = f.desc;
        let ty = match d.ty {
            MetricType::Counter => "counter",
            MetricType::Gauge | MetricType::Info => "gauge",
            MetricType::Histogram => "histogram",
        };
        out.push_str(&format!("# HELP {} {}\n", d.name, escape_help(d.help)));
        out.push_str(&format!("# TYPE {} {ty}\n", d.name));
        for s in &f.samples {
            match &s.value {
                Value::Counter(n) | Value::Gauge(n) => {
                    out.push_str(&format!(
                        "{}{} {}\n",
                        d.name,
                        label_block(d, &s.labels, None),
                        fmt_number(*n)
                    ));
                }
                Value::Info => {
                    out.push_str(&format!(
                        "{}{} 1\n",
                        d.name,
                        label_block(d, &s.labels, None)
                    ));
                }
                Value::Histogram { buckets, sum } => {
                    let mut cum: u64 = 0;
                    for (bound, c) in d.buckets.iter().zip(buckets) {
                        cum = cum.saturating_add(*c);
                        let le = fmt_f64(*bound);
                        let block = label_block(d, &s.labels, Some(&le));
                        out.push_str(&format!("{}_bucket{block} {cum}\n", d.name));
                    }
                    let block = label_block(d, &s.labels, None);
                    out.push_str(&format!("{}_sum{block} {}\n", d.name, fmt_f64(*sum)));
                    out.push_str(&format!("{}_count{block} {cum}\n", d.name));
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metric::metrics;

    fn ns(id: &str) -> ExportScope {
        ExportScope::Namespace(id.to_owned())
    }

    fn sample(scope: &ExportScope, labels: &[(&'static str, &str)], value: Value) -> Sample {
        Sample {
            scope: scope.clone(),
            labels: labels.iter().map(|(k, v)| (*k, (*v).to_owned())).collect(),
            value,
        }
    }

    fn families(scope: &ExportScope) -> Vec<Family> {
        let mut buckets = vec![0_u64; metrics::S3_REQUEST_DURATION_SECONDS.buckets.len()];
        for (i, n) in [(3, 1), (12, 2), (18, 1)] {
            if let Some(b) = buckets.get_mut(i) {
                *b = n;
            }
        }
        vec![
            Family {
                desc: &metrics::LB_RETRIES_TOTAL,
                samples: vec![sample(scope, &[], Value::Counter(Number::U64(7)))],
            },
            Family {
                desc: &metrics::STORAGE_LOGICAL_BYTES,
                samples: vec![sample(
                    scope,
                    &[("state", "committed")],
                    Value::Gauge(Number::U64(1024)),
                )],
            },
            Family {
                desc: &metrics::S3_REQUEST_DURATION_SECONDS,
                samples: vec![sample(
                    scope,
                    &[("op", "GetObject"), ("outcome", "ok")],
                    Value::Histogram { buckets, sum: 3.5 },
                )],
            },
            Family {
                desc: &metrics::IO_TRANSFORM_MODE,
                samples: vec![sample(
                    scope,
                    &[("stage", "compression"), ("provider", "none")],
                    Value::Info,
                )],
            },
        ]
    }

    const GOLDEN: &str = "\
# HELP nvstx_lb_retries_total LB metric list (MVP §16 L1099)
# TYPE nvstx_lb_retries_total counter
nvstx_lb_retries_total 7
# HELP nvstx_storage_logical_bytes Logical/physical bytes; physical published separately (MVP §16 L1093; MVP §6 L456; MVP §16 L1123)
# TYPE nvstx_storage_logical_bytes gauge
nvstx_storage_logical_bytes{state=\"committed\"} 1024
# HELP nvstx_s3_request_duration_seconds GET/PUT/list/search latency percentiles (MVP §16 L1093)
# TYPE nvstx_s3_request_duration_seconds histogram
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"0.0001\"} 0
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"0.00025\"} 0
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"0.0005\"} 0
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"0.001\"} 1
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"0.0025\"} 1
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"0.005\"} 1
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"0.01\"} 1
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"0.025\"} 1
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"0.05\"} 1
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"0.1\"} 1
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"0.25\"} 1
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"0.5\"} 1
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"1\"} 3
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"2.5\"} 3
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"5\"} 3
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"10\"} 3
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"30\"} 3
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"60\"} 3
nvstx_s3_request_duration_seconds_bucket{op=\"GetObject\",outcome=\"ok\",le=\"+Inf\"} 4
nvstx_s3_request_duration_seconds_sum{op=\"GetObject\",outcome=\"ok\"} 3.5
nvstx_s3_request_duration_seconds_count{op=\"GetObject\",outcome=\"ok\"} 4
# HELP nvstx_io_transform_mode Active transform/provider modes with explicit none (MVP §16 L1093)
# TYPE nvstx_io_transform_mode gauge
nvstx_io_transform_mode{stage=\"compression\",provider=\"none\"} 1
";

    /// S422-R6 golden: a counter, a gauge, a histogram and an info metric of one namespace scope, byte for byte.
    #[test]
    fn prometheus_golden_one_scope() {
        let scope = ns("ns_1");
        assert_eq!(render(&scope, &families(&scope)).unwrap(), GOLDEN);
    }

    /// Label values escape `\`, `"` and newline; HELP escapes `\` and newline.
    #[test]
    fn prometheus_label_escaping() {
        let scope = ns("ns_1");
        let f = Family {
            desc: &metrics::BACKUP_RPO_LAG_SECONDS,
            samples: vec![sample(
                &scope,
                &[("policy", "a\\b\"c\nd")],
                Value::Gauge(Number::F64(0.25)),
            )],
        };
        let text = render(&scope, &[f]).unwrap();
        assert!(
            text.ends_with("nvstx_backup_rpo_lag_seconds{policy=\"a\\\\b\\\"c\\nd\"} 0.25\n"),
            "{text}"
        );
        assert_eq!(escape_help("x\\y\nz"), "x\\\\y\\nz");
    }

    /// A sample of another scope is refused and nothing is rendered; so is a metric not exported in the scope's class,
    /// an undeclared key and a value of the wrong kind. The same families in their own scope render (paired positive).
    #[test]
    fn prometheus_foreign_scope_refused() {
        let mine = ns("ns_1");
        assert!(render(&mine, &families(&mine)).is_ok());
        let mut mixed = families(&mine);
        if let Some(f) = mixed.get_mut(1) {
            f.samples.push(sample(
                &ns("ns_2"),
                &[("state", "staging")],
                Value::Gauge(Number::U64(1)),
            ));
        }
        assert_eq!(
            render(&mine, &mixed),
            Err(RenderError::ForeignScope {
                metric: "nvstx_storage_logical_bytes"
            })
        );
        let sys = Family {
            desc: &metrics::IO_STAGE_PEAK_DEPTH,
            samples: vec![],
        };
        assert_eq!(
            render(&mine, &[sys]),
            Err(RenderError::ScopeNotExported {
                metric: "nvstx_io_stage_peak_depth"
            })
        );
        let undeclared = Family {
            desc: &metrics::LB_RETRIES_TOTAL,
            samples: vec![sample(
                &mine,
                &[("bucket_name", "b")],
                Value::Counter(Number::U64(1)),
            )],
        };
        assert_eq!(
            render(&mine, &[undeclared]),
            Err(RenderError::UndeclaredLabel {
                metric: "nvstx_lb_retries_total",
                key: "bucket_name"
            })
        );
        let wrong = Family {
            desc: &metrics::LB_RETRIES_TOTAL,
            samples: vec![sample(&mine, &[], Value::Gauge(Number::U64(1)))],
        };
        assert_eq!(
            render(&mine, &[wrong]),
            Err(RenderError::WrongValue {
                metric: "nvstx_lb_retries_total"
            })
        );
    }
}
