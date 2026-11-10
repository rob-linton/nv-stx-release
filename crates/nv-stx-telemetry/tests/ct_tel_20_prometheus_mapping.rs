//! CT-TEL-20, mapping half (SEAM-18 §3.29 row "Prometheus mapping"; owner ruling S422-R0; S4.22 S0+): the renderer
//! `export::prometheus::render` follows the published mapping `schemas/telemetry/prometheus-mapping.v1.toml`.
//!
//! - `ct_tel_20_every_type_renders_by_its_mapping_rule` interprets the file's rules (HELP source and escaping, the
//!   TYPE word, the sample templates, label order, `le` placement, value escaping, value forms) and compares the
//!   interpreter's text with `render` for one registered metric of every type. A change to the renderer or to the file
//!   alone fails it.
//! - `ct_tel_20_prometheus_golden_hand_written` is the independent oracle: its expected text was written by hand from
//!   the mapping's rules, never captured from `render` (promtool is not available on the builder; S0+ report).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use nv_stx_telemetry::export::prometheus::{
    ExportScope, Family, Number, RenderError, Sample, Value, render,
};
use nv_stx_telemetry::metric::{MetricDesc, MetricType, ScopeClass, metrics};

const MAPPING: &str = include_str!("../../../schemas/telemetry/prometheus-mapping.v1.toml");

fn mapping() -> toml::Table {
    MAPPING
        .parse::<toml::Table>()
        .expect("prometheus-mapping.v1.toml parses")
}

fn text<'a>(m: &'a toml::Table, section: &str, key: &str) -> &'a str {
    m[section][key]
        .as_str()
        .unwrap_or_else(|| panic!("[{section}].{key} is a string"))
}

fn flag(m: &toml::Table, section: &str, key: &str) -> bool {
    m[section][key]
        .as_bool()
        .unwrap_or_else(|| panic!("[{section}].{key} is a boolean"))
}

/// An `escape`-style list of `[from, to]` pairs, applied in order.
fn pairs(m: &toml::Table, section: &str, key: &str) -> Vec<(String, String)> {
    m[section][key]
        .as_array()
        .unwrap_or_else(|| panic!("[{section}].{key} is an array"))
        .iter()
        .map(|p| {
            let p = p.as_array().expect("a [from, to] pair");
            assert_eq!(p.len(), 2, "[{section}].{key}: a pair has two members");
            (
                p[0].as_str().unwrap().to_owned(),
                p[1].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn escape(s: &str, with: &[(String, String)]) -> String {
    with.iter()
        .fold(s.to_owned(), |acc, (from, to)| acc.replace(from, to))
}

/// The registry `type` word (metrics.v1.toml) of `t`.
fn type_word(t: MetricType) -> &'static str {
    match t {
        MetricType::Counter => "counter",
        MetricType::Gauge => "gauge",
        MetricType::Histogram => "histogram",
        MetricType::Info => "info",
    }
}

/// The one `[[rule]]` of registry type `ty`: its TYPE word and sample templates.
fn rule(m: &toml::Table, ty: &str) -> (String, Vec<String>) {
    let rules: Vec<&toml::Value> = m["rule"]
        .as_array()
        .expect("[[rule]]")
        .iter()
        .filter(|r| r["type"].as_str() == Some(ty))
        .collect();
    assert_eq!(rules.len(), 1, "exactly one rule for type {ty}");
    let r = rules[0];
    let samples = r["samples"]
        .as_array()
        .expect("samples")
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect();
    (r["type_line"].as_str().unwrap().to_owned(), samples)
}

/// A float as the mapping's `[value]` section prescribes.
fn float(m: &toml::Table, x: f64) -> String {
    assert_eq!(
        text(m, "value", "float"),
        "shortest_round_trip_no_exponent",
        "the interpreter knows this float form only"
    );
    if x.is_nan() {
        text(m, "value", "nan").to_owned()
    } else if x == f64::INFINITY {
        text(m, "value", "positive_infinity").to_owned()
    } else if x == f64::NEG_INFINITY {
        text(m, "value", "negative_infinity").to_owned()
    } else {
        // Rust's f64 Display is the shortest round-trip decimal and never writes an exponent.
        format!("{x}")
    }
}

fn number(m: &toml::Table, n: Number) -> String {
    match n {
        Number::U64(v) => {
            assert_eq!(text(m, "value", "integer"), "decimal");
            v.to_string()
        }
        Number::F64(v) => float(m, v),
    }
}

/// The `{labels}` block of a sample of `d` under the mapping's `[labels]` section.
fn labels(
    m: &toml::Table,
    d: &MetricDesc,
    have: &[(&'static str, String)],
    le: Option<String>,
) -> String {
    assert_eq!(
        text(m, "labels", "order"),
        "registry",
        "the interpreter knows registry order only"
    );
    assert_eq!(text(m, "labels", "le"), "last_on_bucket");
    let esc = pairs(m, "labels", "value_escape");
    let mut parts: Vec<String> = d
        .labels
        .iter()
        .filter_map(|l| have.iter().find(|(k, _)| *k == l.key))
        .map(|(k, v)| format!("{k}=\"{}\"", escape(v, &esc)))
        .collect();
    if let Some(le) = le {
        parts.push(format!("le=\"{le}\""));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(
            "{}{}{}",
            text(m, "labels", "open"),
            parts.join(text(m, "labels", "separator")),
            text(m, "labels", "close")
        )
    }
}

/// The exposition of one family, built from the mapping file alone.
fn expected(m: &toml::Table, f: &Family) -> String {
    let d = f.desc;
    let nl = text(m, "exposition", "line_end");
    assert_eq!(text(m, "help", "source"), "basis");
    let mut out = format!(
        "# HELP {} {}{nl}",
        d.name,
        escape(d.help, &pairs(m, "help", "escape"))
    );
    let (type_line, templates) = rule(m, type_word(d.ty));
    out.push_str(&format!("# TYPE {} {type_line}{nl}", d.name));
    for s in &f.samples {
        let plain = labels(m, d, &s.labels, None);
        for t in &templates {
            let line = |le: Option<String>, cumulative: u64, sum: &str, count: u64, value: &str| {
                let with_le = labels(m, d, &s.labels, le);
                t.replace("{name}", d.name)
                    .replace("{labels+le}", &with_le)
                    .replace("{labels}", &plain)
                    .replace("{value}", value)
                    .replace("{cumulative}", &cumulative.to_string())
                    .replace("{sum}", sum)
                    .replace("{count}", &count.to_string())
            };
            match &s.value {
                Value::Counter(n) | Value::Gauge(n) => {
                    out.push_str(&line(None, 0, "", 0, &number(m, *n)));
                    out.push_str(nl);
                }
                Value::Info => {
                    out.push_str(&line(None, 0, "", 0, ""));
                    out.push_str(nl);
                }
                Value::Histogram { buckets, sum } => {
                    let total: u64 = buckets.iter().sum();
                    if t.contains("{labels+le}") {
                        let mut cum = 0_u64;
                        for (bound, c) in d.buckets.iter().zip(buckets) {
                            cum += c;
                            out.push_str(&line(Some(float(m, *bound)), cum, "", 0, ""));
                            out.push_str(nl);
                        }
                    } else {
                        out.push_str(&line(None, 0, &float(m, *sum), total, ""));
                        out.push_str(nl);
                    }
                }
            }
        }
    }
    out
}

fn sample(scope: &ExportScope, labels: &[(&'static str, &str)], value: Value) -> Sample {
    Sample {
        scope: scope.clone(),
        labels: labels.iter().map(|(k, v)| (*k, (*v).to_owned())).collect(),
        value,
    }
}

/// The header, the exposition section and one rule for every registry type, and no rule for anything else.
#[test]
fn ct_tel_20_mapping_header_and_one_rule_per_type() {
    let m = mapping();
    assert_eq!(m["x-nv-stx-seam"].as_str(), Some("SEAM-18"));
    assert_eq!(m["x-nv-stx-seam-version"].as_str(), Some("1.0"));
    assert_eq!(text(&m, "exposition", "format"), "text");
    let v = text(&m, "exposition", "format_version");
    assert_eq!(v, "0.0.4");
    assert_eq!(
        text(&m, "exposition", "content_type"),
        format!("text/plain; version={v}; charset=utf-8")
    );
    assert_eq!(text(&m, "exposition", "line_end"), "\n");
    let mut types: Vec<&str> = m["rule"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["type"].as_str().unwrap())
        .collect();
    types.sort_unstable();
    assert_eq!(types, ["counter", "gauge", "histogram", "info"]);
    for d in metrics::ALL {
        let _ = rule(&m, type_word(d.ty));
    }
    // An exposition with no family is empty.
    assert_eq!(render(&ExportScope::System, &[]).unwrap(), "");
}

/// One registered metric of every type, its labels given out of registry order, with a key missing, values that need
/// escaping and the non-finite float forms: `render` equals what the mapping's rules produce.
#[test]
fn ct_tel_20_every_type_renders_by_its_mapping_rule() {
    let m = mapping();
    let sys = ExportScope::System;
    let mut buckets = vec![0_u64; metrics::MD_LIST_PAGE_SECONDS.buckets.len()];
    buckets[0] = 2;
    buckets[7] = 1;
    *buckets.last_mut().unwrap() = 3;
    let system = vec![
        Family {
            desc: &metrics::MD_TXN_TOTAL,
            samples: vec![
                sample(
                    &sys,
                    &[("class", "metadata_control"), ("outcome", "ok")],
                    Value::Counter(Number::U64(u64::MAX)),
                ),
                sample(
                    &sys,
                    &[("outcome", "failed")],
                    Value::Counter(Number::U64(0)),
                ),
            ],
        },
        Family {
            desc: &metrics::CORE_MEMORY_BYTES,
            samples: vec![
                sample(
                    &sys,
                    &[("kind", "rss"), ("service", "a\\b\"c\nd")],
                    Value::Gauge(Number::F64(0.1)),
                ),
                sample(&sys, &[], Value::Gauge(Number::F64(f64::NAN))),
                sample(
                    &sys,
                    &[("kind", "pss")],
                    Value::Gauge(Number::F64(f64::NEG_INFINITY)),
                ),
                sample(&sys, &[], Value::Gauge(Number::F64(1e-7))),
            ],
        },
        Family {
            desc: &metrics::MD_LIST_PAGE_SECONDS,
            samples: vec![sample(
                &sys,
                &[("acl", "open"), ("cache", "warm")],
                Value::Histogram { buckets, sum: 1e21 },
            )],
        },
    ];
    let want: String = system.iter().map(|f| expected(&m, f)).collect();
    assert_eq!(render(&sys, &system).unwrap(), want);

    let ns = ExportScope::Namespace("ns_1".to_owned());
    let info = vec![Family {
        desc: &metrics::IO_TRANSFORM_MODE,
        samples: vec![sample(
            &ns,
            &[("provider", "none"), ("stage", "compression")],
            Value::Info,
        )],
    }];
    assert_eq!(render(&ns, &info).unwrap(), expected(&m, &info[0]));
}

/// The `[scope]` rules: one scope, a row must include it, and a violation refuses the whole render (a duplicate label
/// key included, since registry order keeps one value per key). The same families in their own scope render.
#[test]
fn ct_tel_20_scope_rules_refuse_the_whole_render() {
    let m = mapping();
    assert!(flag(&m, "scope", "one_scope"));
    assert!(flag(&m, "scope", "row_scope_must_include"));
    assert_eq!(text(&m, "scope", "on_violation"), "refuse_whole_render");
    let sys = ExportScope::System;
    let good = Family {
        desc: &metrics::MD_TXN_TOTAL,
        samples: vec![sample(&sys, &[], Value::Counter(Number::U64(1)))],
    };
    assert!(render(&sys, std::slice::from_ref(&good)).is_ok());
    for (scope, desc) in [
        (sys.clone(), &metrics::IO_TRANSFORM_MODE),
        (
            ExportScope::Namespace("ns_1".to_owned()),
            &metrics::MD_TXN_TOTAL,
        ),
    ] {
        assert!(!desc.allows(scope.class()));
        let foreign = Family {
            desc,
            samples: vec![],
        };
        assert_eq!(
            render(&scope, &[foreign]),
            Err(RenderError::ScopeNotExported { metric: desc.name })
        );
    }
    assert!(metrics::MD_TXN_TOTAL.allows(ScopeClass::System));
    let mixed = Family {
        desc: &metrics::MD_TXN_TOTAL,
        samples: vec![sample(
            &ExportScope::Opaque,
            &[],
            Value::Counter(Number::U64(1)),
        )],
    };
    assert_eq!(
        render(&sys, &[good.clone(), mixed]),
        Err(RenderError::ForeignScope {
            metric: "nvstx_md_txn_total"
        })
    );
    let twice = Family {
        desc: &metrics::MD_TXN_TOTAL,
        samples: vec![sample(
            &sys,
            &[("outcome", "ok"), ("class", "x"), ("outcome", "failed")],
            Value::Counter(Number::U64(1)),
        )],
    };
    assert_eq!(
        render(&sys, &[good, twice]),
        Err(RenderError::DuplicateLabel {
            metric: "nvstx_md_txn_total",
            key: "outcome"
        })
    );
}

/// Hand-written from the mapping's rules (not captured from `render`): a counter, a gauge and a histogram of the system
/// scope, and an info metric of one namespace scope.
const GOLDEN_SYSTEM: &str = r#"# HELP nvstx_md_txn_total Registered rows owned by SEAM-03 (§3.11 contribution rule); SEAM-03 §3.24
# TYPE nvstx_md_txn_total counter
nvstx_md_txn_total{outcome="ok",class="metadata_control"} 42
nvstx_md_txn_total{outcome="failed"} 3
# HELP nvstx_core_memory_bytes CPU and memory pressure (MVP §16 L1093); RSS/PSS/cgroup (ADMIN §1.2 L52)
# TYPE nvstx_core_memory_bytes gauge
nvstx_core_memory_bytes{service="agent",kind="rss"} 8388608
nvstx_core_memory_bytes{service="x\"y\\z\nw",kind="pss"} 4096
# HELP nvstx_md_list_page_seconds Registered rows owned by SEAM-03 (§3.11 contribution rule); SEAM-03 §3.24
# TYPE nvstx_md_list_page_seconds histogram
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="0.0001"} 2
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="0.00025"} 2
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="0.0005"} 2
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="0.001"} 2
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="0.0025"} 3
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="0.005"} 3
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="0.01"} 3
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="0.025"} 3
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="0.05"} 3
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="0.1"} 3
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="0.25"} 3
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="0.5"} 3
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="1"} 3
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="2.5"} 3
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="5"} 3
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="10"} 3
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="30"} 3
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="60"} 3
nvstx_md_list_page_seconds_bucket{cache="warm",acl="open",le="+Inf"} 4
nvstx_md_list_page_seconds_sum{cache="warm",acl="open"} 75.00213
nvstx_md_list_page_seconds_count{cache="warm",acl="open"} 4
"#;

const GOLDEN_NAMESPACE: &str = r#"# HELP nvstx_io_transform_mode Active transform/provider modes with explicit none (MVP §16 L1093)
# TYPE nvstx_io_transform_mode gauge
nvstx_io_transform_mode{stage="compression",provider="none"} 1
"#;

#[test]
fn ct_tel_20_prometheus_golden_hand_written() {
    let sys = ExportScope::System;
    let mut buckets = vec![0_u64; metrics::MD_LIST_PAGE_SECONDS.buckets.len()];
    buckets[0] = 2; // 0.00005 and 0.00008 s
    buckets[4] = 1; // 0.002 s, in (0.001, 0.0025]
    buckets[18] = 1; // 75 s, above 60: +Inf only
    let system = [
        Family {
            desc: &metrics::MD_TXN_TOTAL,
            samples: vec![
                sample(
                    &sys,
                    &[("class", "metadata_control"), ("outcome", "ok")],
                    Value::Counter(Number::U64(42)),
                ),
                sample(
                    &sys,
                    &[("outcome", "failed")],
                    Value::Counter(Number::U64(3)),
                ),
            ],
        },
        Family {
            desc: &metrics::CORE_MEMORY_BYTES,
            samples: vec![
                sample(
                    &sys,
                    &[("kind", "rss"), ("service", "agent")],
                    Value::Gauge(Number::U64(8_388_608)),
                ),
                sample(
                    &sys,
                    &[("service", "x\"y\\z\nw"), ("kind", "pss")],
                    Value::Gauge(Number::U64(4096)),
                ),
            ],
        },
        Family {
            desc: &metrics::MD_LIST_PAGE_SECONDS,
            samples: vec![sample(
                &sys,
                &[("acl", "open"), ("cache", "warm")],
                Value::Histogram {
                    buckets,
                    sum: 75.00213,
                },
            )],
        },
    ];
    assert_eq!(render(&sys, &system).unwrap(), GOLDEN_SYSTEM);

    let ns = ExportScope::Namespace("ns_1".to_owned());
    let info = [Family {
        desc: &metrics::IO_TRANSFORM_MODE,
        samples: vec![sample(
            &ns,
            &[("provider", "none"), ("stage", "compression")],
            Value::Info,
        )],
    }];
    assert_eq!(render(&ns, &info).unwrap(), GOLDEN_NAMESPACE);
}
