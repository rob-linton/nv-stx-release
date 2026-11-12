//! `GET /v1/system/metrics` (S4.22 step 2; SEAM-17 §3.12 M1 row; SEAM-18 §3.11, §3.12, §3.29): this node's
//! system-scope series in the Prometheus text exposition format 0.0.4.
//!
//! - **What is served.** Only what the agent measures at request time: its own `Rss:` and `Pss:` from
//!   `/proc/self/smaps_rollup`, as the registered row `nvstx_core_memory_bytes{service="agent",kind="rss"|"pss"}`
//!   ([`HostMetrics`], through the footprint's [`FootprintSources`] and `parse_smaps_bytes`, so both read one way). The
//!   label text `agent` is the agent's SEAM-13 role name (SEAM-02 §3.7). The footprint's slice-wide CPU and cgroup
//!   values are not this service's, so they are not served as `{service="agent"}`.
//! - **Export self-metrics (S4.22 S3).** The `nvstx_tel_export_*` rows of SEAM-18 ruling Q2, from CP-006's last
//!   sink-status report ([`export_families`]).
//! - **Unknown is never 0.** A reading that cannot be taken omits its series; every reading missing is an empty, valid
//!   exposition (SEAM-18 INV-TEL-15).
//! - **System scope only.** [`system_exposition`] keeps a family only when the registry exports it at system scope,
//!   and only its `ExportScope::System` samples; a family left with no sample is omitted (no HELP or TYPE). It then
//!   renders for `ExportScope::System`, which refuses the whole render on anything foreign that is still left
//!   (SEAM-18 INV-TEL-09, INV-TEL-10).

use std::path::Path;

use nv_stx_telemetry::export::prometheus::{
    self, ExportScope, Family, Number, RenderError, Sample, Value,
};
use nv_stx_telemetry::metric::{ScopeClass, metrics};

use super::observability_store::ExportReport;
use crate::footprint::{FootprintSources, SMAPS_ROLLUP, parse_smaps_bytes};

/// The `service` label of the agent's own series: its SEAM-13 role name (SEAM-02 §3.7).
pub(crate) const SERVICE_AGENT: &str = "agent";

/// Where the route's families come from. [`HostMetrics`] measures the agent; the tests inject a double.
pub(crate) trait SystemMetricSource: Send + Sync {
    /// The families measured now. A family may carry samples of any scope: [`system_exposition`] filters them.
    fn families(&self) -> Vec<Family>;
}

/// The agent's own measurements over footprint sources (the host's, or a test's).
pub(crate) struct HostMetrics<S> {
    sources: S,
}

impl<S> HostMetrics<S> {
    /// The measurements over `sources`.
    pub(crate) const fn new(sources: S) -> Self {
        Self { sources }
    }
}

impl<S: FootprintSources + Send + Sync> SystemMetricSource for HostMetrics<S> {
    fn families(&self) -> Vec<Family> {
        let text = match self.sources.read_file(Path::new(SMAPS_ROLLUP)) {
            Ok(t) => t,
            Err(e) => {
                // SEAM-18 INV-TEL-15: an unreadable source omits its series, never a 0
                tracing::debug!(error = %e, "system metrics: smaps_rollup unreadable; the memory series are omitted");
                return Vec::new();
            }
        };
        let mut samples = Vec::new();
        for (kind, key) in [("rss", "Rss:"), ("pss", "Pss:")] {
            match parse_smaps_bytes(&text, key) {
                Ok(bytes) => samples.push(Sample {
                    scope: ExportScope::System,
                    labels: vec![
                        ("service", SERVICE_AGENT.to_owned()),
                        ("kind", kind.to_owned()),
                    ],
                    value: Value::Gauge(Number::U64(bytes)),
                }),
                // SEAM-18 INV-TEL-15: a missing or unparsable reading omits its series, never a 0
                Err(reason) => {
                    tracing::debug!(kind, reason, "system metrics: a memory reading is omitted");
                }
            }
        }
        if samples.is_empty() {
            return Vec::new();
        }
        vec![Family {
            desc: &metrics::CORE_MEMORY_BYTES,
            samples,
        }]
    }
}

/// The CP-006 export self-metrics (S4.22 S3; SEAM-18 owner ruling Q2) from the provider's last sink-status `report`,
/// one series per configured sink (at most 16, `MAX_SINKS`): `nvstx_tel_export_spool_bytes{sink}`,
/// `nvstx_tel_export_dropped_total{sink,plane}` (the spool holds only the metrics plane, so no other plane has a
/// series), `nvstx_tel_export_batches_total{sink,result}` and `nvstx_tel_export_reconnects_total{sink}`. No report (no
/// provider session yet, or no sink) gives no family: unknown is never 0 (SEAM-18 INV-TEL-15).
pub(crate) fn export_families(report: Option<&ExportReport>) -> Vec<Family> {
    let Some(r) = report.filter(|r| !r.sinks.is_empty()) else {
        return Vec::new();
    };
    let sys = |labels: Vec<(&'static str, String)>, value: Value| Sample {
        scope: ExportScope::System,
        labels,
        value,
    };
    let count = |n: u64| Value::Counter(Number::U64(n));
    let (mut spool, mut dropped, mut batches, mut reconnects) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for s in &r.sinks {
        let sink = || ("sink", s.name.clone());
        spool.push(sys(
            vec![sink()],
            Value::Gauge(Number::U64(s.backlog_bytes)),
        ));
        dropped.push(sys(
            vec![sink(), ("plane", "metrics".to_owned())],
            count(s.dropped_batches),
        ));
        for (result, n) in [
            ("ok", s.exported_batches),
            ("retried", s.retried_batches),
            ("rejected", s.failed_batches),
            ("dropped", s.dropped_batches),
        ] {
            batches.push(sys(vec![sink(), ("result", result.to_owned())], count(n)));
        }
        reconnects.push(sys(vec![sink()], count(s.reconnects)));
    }
    vec![
        Family {
            desc: &metrics::TEL_EXPORT_SPOOL_BYTES,
            samples: spool,
        },
        Family {
            desc: &metrics::TEL_EXPORT_DROPPED_TOTAL,
            samples: dropped,
        },
        Family {
            desc: &metrics::TEL_EXPORT_BATCHES_TOTAL,
            samples: batches,
        },
        Family {
            desc: &metrics::TEL_EXPORT_RECONNECTS_TOTAL,
            samples: reconnects,
        },
    ]
}

/// The system-scope exposition of `families` and the number of samples left out. A family the registry does not
/// export at system scope is left out whole; of the rest, only the `ExportScope::System` samples are kept, and a
/// family with none is omitted.
///
/// # Errors
/// The renderer's [`RenderError`] for what the filter keeps but its row refuses (an undeclared label, a wrong value
/// kind); nothing is rendered then.
pub(crate) fn system_exposition(families: &[Family]) -> Result<(String, usize), RenderError> {
    let mut dropped = 0usize;
    let mut kept = Vec::with_capacity(families.len());
    for f in families {
        // SEAM-18 INV-TEL-09: a namespace-private or opaque series never leaves in the system scope's text
        if !f.desc.allows(ScopeClass::System) {
            dropped = dropped.saturating_add(f.samples.len());
            continue;
        }
        // SEAM-18 INV-TEL-10: a sample of another scope (a namespace's) is dropped, so no namespace identifier leaves
        let samples: Vec<Sample> = f
            .samples
            .iter()
            .filter(|s| s.scope == ExportScope::System)
            .cloned()
            .collect();
        dropped = dropped.saturating_add(f.samples.len().saturating_sub(samples.len()));
        if samples.is_empty() {
            continue;
        }
        kept.push(Family {
            desc: f.desc,
            samples,
        });
    }
    prometheus::render(&ExportScope::System, &kept).map(|text| (text, dropped))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn sample(scope: ExportScope, labels: &[(&'static str, &str)], value: Value) -> Sample {
        Sample {
            scope,
            labels: labels.iter().map(|(k, v)| (*k, (*v).to_owned())).collect(),
            value,
        }
    }

    fn gauge(n: u64) -> Value {
        Value::Gauge(Number::U64(n))
    }

    /// The filter on its own: a namespace-only family and an opaque one are dropped whole, a mixed family keeps only
    /// its system sample, a family with no system sample is omitted (no HELP or TYPE), and the drop count is the
    /// number of samples left out. PRESERVE: the system samples render, byte for byte.
    #[test]
    fn the_system_filter_keeps_only_system_samples_and_counts_the_rest() {
        let ns = || ExportScope::Namespace("ns_1".to_owned());
        let families = vec![
            Family {
                desc: &metrics::S3_REQUEST_DURATION_SECONDS,
                samples: vec![sample(
                    ns(),
                    &[("op", "GetObject"), ("outcome", "ok")],
                    Value::Histogram {
                        buckets: vec![0; metrics::S3_REQUEST_DURATION_SECONDS.buckets.len()],
                        sum: 0.0,
                    },
                )],
            },
            Family {
                desc: &metrics::LB_FRONTEND_BYTES_TOTAL,
                samples: vec![sample(
                    ExportScope::Opaque,
                    &[("frontend", "f1")],
                    Value::Counter(Number::U64(9)),
                )],
            },
            Family {
                desc: &metrics::STORAGE_LOGICAL_BYTES,
                samples: vec![
                    sample(ns(), &[("state", "committed")], gauge(7)),
                    sample(ExportScope::System, &[("state", "committed")], gauge(4096)),
                ],
            },
            Family {
                desc: &metrics::STORAGE_PHYSICAL_BYTES,
                samples: vec![sample(ns(), &[("state", "committed")], gauge(3))],
            },
        ];
        let (text, dropped) = system_exposition(&families).unwrap();
        assert_eq!(dropped, 4);
        let storage = metrics::STORAGE_LOGICAL_BYTES.name;
        assert_eq!(
            text,
            format!(
                "# HELP {storage} {}\n# TYPE {storage} gauge\n{storage}{{state=\"committed\"}} 4096\n",
                metrics::STORAGE_LOGICAL_BYTES.help
            )
        );
        for absent in [
            metrics::S3_REQUEST_DURATION_SECONDS.name,
            metrics::LB_FRONTEND_BYTES_TOTAL.name,
            metrics::STORAGE_PHYSICAL_BYTES.name,
            "ns_1",
        ] {
            assert!(!text.contains(absent), "{absent}: {text}");
        }
        // nothing to render is the empty, valid exposition, and nothing was dropped
        assert_eq!(system_exposition(&[]).unwrap(), (String::new(), 0));
    }

    /// What the filter keeps but its row refuses is the renderer's refusal, never a partial text.
    #[test]
    fn a_kept_sample_its_row_refuses_fails_the_whole_render() {
        let families = vec![
            Family {
                desc: &metrics::STORAGE_LOGICAL_BYTES,
                samples: vec![sample(
                    ExportScope::System,
                    &[("state", "staging")],
                    gauge(1),
                )],
            },
            Family {
                desc: &metrics::CORE_MEMORY_BYTES,
                samples: vec![sample(ExportScope::System, &[("bucket", "b")], gauge(1))],
            },
        ];
        assert_eq!(
            system_exposition(&families),
            Err(RenderError::UndeclaredLabel {
                metric: metrics::CORE_MEMORY_BYTES.name,
                key: "bucket"
            })
        );
    }

    struct Smaps(Option<&'static str>);

    impl FootprintSources for Smaps {
        fn read_file(&self, path: &Path) -> std::io::Result<String> {
            assert_eq!(path, Path::new(SMAPS_ROLLUP));
            self.0
                .map(str::to_owned)
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        }
        fn systemctl_show(&self, _: &str, _: &[&str]) -> std::io::Result<String> {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        }
        fn dir_apparent_size(&self, _: &Path) -> Result<u64, &'static str> {
            Err("missing")
        }
        fn monotonic_ms(&self) -> Option<u64> {
            None
        }
        fn wall_unix_millis(&self) -> Option<u64> {
            None
        }
        fn path_exists(&self, _: &Path) -> bool {
            false
        }
    }

    fn values(f: &[Family]) -> Vec<(String, Value)> {
        f.iter()
            .flat_map(|f| f.samples.iter())
            .map(|s| (s.labels[1].1.clone(), s.value.clone()))
            .collect()
    }

    /// M3/M4: both readings are served in bytes; a missing line, an unparsable one or an unreadable file omits the
    /// series, never a 0.
    #[test]
    fn host_metrics_serve_the_readings_and_omit_what_is_unknown() {
        let both = HostMetrics::new(Smaps(Some("Rss: 1234 kB\nPss: 1000 kB\n"))).families();
        assert_eq!(both.len(), 1);
        assert_eq!(both[0].desc.name, metrics::CORE_MEMORY_BYTES.name);
        assert_eq!(
            both[0].samples[0].labels,
            vec![("service", "agent".to_owned()), ("kind", "rss".to_owned())]
        );
        assert_eq!(
            values(&both),
            vec![
                ("rss".to_owned(), gauge(1_263_616)),
                ("pss".to_owned(), gauge(1_024_000))
            ]
        );
        let rss_only = HostMetrics::new(Smaps(Some("Rss: 1234 kB\nPss: x kB\n"))).families();
        assert_eq!(
            values(&rss_only),
            vec![("rss".to_owned(), gauge(1_263_616))]
        );
        assert!(
            HostMetrics::new(Smaps(Some("nothing\n")))
                .families()
                .is_empty()
        );
        assert!(HostMetrics::new(Smaps(None)).families().is_empty());
    }

    /// S4.22 S0+: the media type the route answers with is the published mapping's `[exposition].content_type`
    /// (`schemas/telemetry/prometheus-mapping.v1.toml`, SEAM-18 §3.29), read from the file's one `content_type` line.
    #[test]
    fn the_route_media_type_is_the_published_mapping() {
        let mapping = include_str!("../../../../schemas/telemetry/prometheus-mapping.v1.toml");
        let lines: Vec<&str> = mapping
            .lines()
            .filter_map(|l| l.strip_prefix("content_type = "))
            .collect();
        assert_eq!(lines.len(), 1, "one content_type line: {lines:?}");
        let published = lines[0]
            .strip_prefix('"')
            .and_then(|l| l.strip_suffix('"'))
            .expect("a quoted TOML string");
        assert_eq!(nv_stx_mgmt_api::metrics::CONTENT_TYPE, published);
    }
}
