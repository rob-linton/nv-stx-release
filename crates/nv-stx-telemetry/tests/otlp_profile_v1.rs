//! OTLP export profile v1 (SEAM-18 §3.29 row "OTLP profile v1"; `schemas/telemetry/otlp-export-profile.v1.md`; S4.22
//! S2b-1): the encoder `export::otlp` against oracles it does not produce. protoc and Python protobuf are not available
//! on the builder, so the oracles are the protobuf wire rules and the vendored upstream `.proto` text.
//!
//! - (a) `otlp_v1_golden_bytes_from_wire_rules`: the expected request bytes are assembled here from the wire rules (key
//!   = field << 3 | wire type, base-128 varints, little-endian fixed64, length-delimited bodies, packed repeated
//!   scalars), with field numbers read from the vendored `.proto` files. They are never captured from the encoder. A
//!   literal byte string anchors the helpers themselves.
//! - (b) `otlp_v1_prost_tags_match_the_vendored_proto`: parses the vendored `.proto` text and the `proto` module's
//!   source, and checks every `#[prost(..., tag = "N")]` against the upstream field's number, type and label, every
//!   oneof and enum value, and the field numbers (a) uses. `otlp_v1_tag_check_can_fail` proves the check refuses a
//!   mutated tag.
//! - (c) `ct_tel_05_otlp_*`: a series not admitted to the system scope never leaves; each refusal has its paired
//!   accepted case.
//! - (d) `otlp_v1_decode_round_trip_consistency_only`: the encoder's output decoded through the same prost structs. A
//!   CONSISTENCY CHECK ONLY: it shares the structs with the encoder, so it cannot find a wrong tag; (a) and (b) can.
//! - `otlp_v1_vendored_files_match_the_recorded_digests`: the vendored files are the recorded upstream bytes.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use nv_stx_telemetry::export::otlp::{
    self, EncodeError, ResponseError, SystemSnapshot, proto, rejected_data_points,
};
use nv_stx_telemetry::export::prometheus::{
    ExportScope, Family, Number, RenderError, Sample, Value,
};
use nv_stx_telemetry::metric::{
    LabelDesc, LabelDomain, MetricDesc, MetricType, ScopeClass, Unit, metrics,
};
use prost::Message;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

// ---------------------------------------------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------------------------------------------

fn vendor() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vendor/opentelemetry")
}

fn upstream_rel() -> String {
    format!(
        "upstream/raw.githubusercontent.com/open-telemetry/opentelemetry-proto/{}",
        otlp::UPSTREAM_TAG
    )
}

const PROTO_FILES: [&str; 4] = [
    "opentelemetry/proto/collector/metrics/v1/metrics_service.proto",
    "opentelemetry/proto/metrics/v1/metrics.proto",
    "opentelemetry/proto/resource/v1/resource.proto",
    "opentelemetry/proto/common/v1/common.proto",
];

fn read_proto(rel: &str) -> String {
    let p = vendor().join(upstream_rel()).join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn otlp_source() -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/export/otlp.rs");
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

// ---------------------------------------------------------------------------------------------------------------
// Field numbers, as written in the vendored .proto files (checked against the parsed text in (b))
// ---------------------------------------------------------------------------------------------------------------

// collector/metrics/v1/metrics_service.proto
const REQ_RESOURCE_METRICS: u64 = 1; // ExportMetricsServiceRequest.resource_metrics
const RESP_PARTIAL_SUCCESS: u64 = 1; // ExportMetricsServiceResponse.partial_success
const PS_REJECTED_DATA_POINTS: u64 = 1; // ExportMetricsPartialSuccess.rejected_data_points
// metrics/v1/metrics.proto
const RM_RESOURCE: u64 = 1; // ResourceMetrics.resource
const RM_SCOPE_METRICS: u64 = 2; // ResourceMetrics.scope_metrics
const SM_SCOPE: u64 = 1; // ScopeMetrics.scope
const SM_METRICS: u64 = 2; // ScopeMetrics.metrics
const M_NAME: u64 = 1; // Metric.name
const M_DESCRIPTION: u64 = 2; // Metric.description
const M_UNIT: u64 = 3; // Metric.unit
const M_GAUGE: u64 = 5; // Metric.gauge (oneof data)
const M_SUM: u64 = 7; // Metric.sum (oneof data)
const M_HISTOGRAM: u64 = 9; // Metric.histogram (oneof data)
const G_DATA_POINTS: u64 = 1; // Gauge.data_points
const SUM_DATA_POINTS: u64 = 1; // Sum.data_points
const SUM_TEMPORALITY: u64 = 2; // Sum.aggregation_temporality
const SUM_MONOTONIC: u64 = 3; // Sum.is_monotonic
const H_DATA_POINTS: u64 = 1; // Histogram.data_points
const H_TEMPORALITY: u64 = 2; // Histogram.aggregation_temporality
const CUMULATIVE: u64 = 2; // AGGREGATION_TEMPORALITY_CUMULATIVE
const NDP_START: u64 = 2; // NumberDataPoint.start_time_unix_nano (fixed64)
const NDP_TIME: u64 = 3; // NumberDataPoint.time_unix_nano (fixed64)
const NDP_AS_DOUBLE: u64 = 4; // NumberDataPoint.as_double (double, oneof value)
const NDP_AS_INT: u64 = 6; // NumberDataPoint.as_int (sfixed64, oneof value)
const NDP_ATTRIBUTES: u64 = 7; // NumberDataPoint.attributes
const HDP_START: u64 = 2; // HistogramDataPoint.start_time_unix_nano (fixed64)
const HDP_TIME: u64 = 3; // HistogramDataPoint.time_unix_nano (fixed64)
const HDP_COUNT: u64 = 4; // HistogramDataPoint.count (fixed64)
const HDP_SUM: u64 = 5; // HistogramDataPoint.sum (optional double)
const HDP_BUCKET_COUNTS: u64 = 6; // HistogramDataPoint.bucket_counts (repeated fixed64, packed)
const HDP_EXPLICIT_BOUNDS: u64 = 7; // HistogramDataPoint.explicit_bounds (repeated double, packed)
const HDP_ATTRIBUTES: u64 = 9; // HistogramDataPoint.attributes
// resource/v1/resource.proto
const RES_ATTRIBUTES: u64 = 1; // Resource.attributes
// common/v1/common.proto
const KV_KEY: u64 = 1; // KeyValue.key
const KV_VALUE: u64 = 2; // KeyValue.value
const AV_STRING: u64 = 1; // AnyValue.string_value (oneof value)
const IS_NAME: u64 = 1; // InstrumentationScope.name

// ---------------------------------------------------------------------------------------------------------------
// Protobuf wire rules (https://protobuf.dev/programming-guides/encoding/), written for these tests
// ---------------------------------------------------------------------------------------------------------------

const WT_VARINT: u64 = 0;
const WT_I64: u64 = 1;
const WT_LEN: u64 = 2;

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = vec![];
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

fn key(field: u64, wire_type: u64) -> Vec<u8> {
    varint((field << 3) | wire_type)
}

fn ld(field: u64, body: &[u8]) -> Vec<u8> {
    [key(field, WT_LEN), varint(body.len() as u64), body.to_vec()].concat()
}

fn string(field: u64, v: &str) -> Vec<u8> {
    ld(field, v.as_bytes())
}

fn fixed64(field: u64, v: u64) -> Vec<u8> {
    [key(field, WT_I64), v.to_le_bytes().to_vec()].concat()
}

fn sfixed64(field: u64, v: i64) -> Vec<u8> {
    [key(field, WT_I64), v.to_le_bytes().to_vec()].concat()
}

fn double(field: u64, v: f64) -> Vec<u8> {
    [key(field, WT_I64), v.to_bits().to_le_bytes().to_vec()].concat()
}

fn uvarint(field: u64, v: u64) -> Vec<u8> {
    [key(field, WT_VARINT), varint(v)].concat()
}

fn packed_fixed64(field: u64, vs: &[u64]) -> Vec<u8> {
    ld(
        field,
        &vs.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<_>>(),
    )
}

fn packed_double(field: u64, vs: &[f64]) -> Vec<u8> {
    ld(
        field,
        &vs.iter()
            .flat_map(|v| v.to_bits().to_le_bytes())
            .collect::<Vec<_>>(),
    )
}

/// `KeyValue{key, value: AnyValue{string_value}}`.
fn kv(k: &str, v: &str) -> Vec<u8> {
    [string(KV_KEY, k), ld(KV_VALUE, &string(AV_STRING, v))].concat()
}

// ---------------------------------------------------------------------------------------------------------------
// Snapshot fixtures
// ---------------------------------------------------------------------------------------------------------------

const START: u64 = 1_700_000_000_000_000_000;
const TIME: u64 = 1_700_000_015_000_000_000;
const SERVICE: &str = "nv-stx-storage";
const INSTANCE: &str = "tp_test_instance";

fn sample(scope: ExportScope, labels: &[(&'static str, &str)], value: Value) -> Sample {
    Sample {
        scope,
        labels: labels.iter().map(|(k, v)| (*k, (*v).to_owned())).collect(),
        value,
    }
}

fn sys(labels: &[(&'static str, &str)], value: Value) -> Sample {
    sample(ExportScope::System, labels, value)
}

fn snapshot(families: &[Family]) -> SystemSnapshot<'_> {
    SystemSnapshot {
        service_name: SERVICE,
        service_instance_id: INSTANCE,
        start_time_unix_nano: START,
        time_unix_nano: TIME,
        families,
    }
}

/// The latency_v1 bounds, written from `schemas/telemetry/histogram-buckets.v1.toml` (without the final `inf`).
const LATENCY_V1_FINITE: [f64; 18] = [
    0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5,
    5.0, 10.0, 30.0, 60.0,
];

fn histogram_buckets() -> Vec<u64> {
    let mut b = vec![0_u64; 19];
    b[3] = 1;
    b[12] = 2;
    b[18] = 1;
    b
}

/// A counter (integer, no labels), a counter (float, labels given out of registry order), a gauge and a histogram,
/// every one exported in the system scope.
fn golden_families() -> Vec<Family> {
    vec![
        Family {
            desc: &metrics::TEL_SPANS_DROPPED_TOTAL,
            samples: vec![sys(&[], Value::Counter(Number::U64(7)))],
        },
        Family {
            desc: &metrics::IO_STAGE_BUSY_SECONDS_TOTAL,
            samples: vec![sys(
                &[("stage", "ingest"), ("dir", "write")],
                Value::Counter(Number::F64(1.5)),
            )],
        },
        Family {
            desc: &metrics::MD_OUTBOX_BYTES,
            samples: vec![sys(&[], Value::Gauge(Number::U64(4096)))],
        },
        Family {
            desc: &metrics::MD_LIST_PAGE_SECONDS,
            samples: vec![sys(
                &[("acl", "open"), ("cache", "warm")],
                Value::Histogram {
                    buckets: histogram_buckets(),
                    sum: 3.5,
                },
            )],
        },
    ]
}

// ---------------------------------------------------------------------------------------------------------------
// (a) golden bytes
// ---------------------------------------------------------------------------------------------------------------

/// The wire helpers against literal bytes written from the encoding guide.
#[test]
fn otlp_v1_wire_helpers_match_literal_bytes() {
    assert_eq!(varint(1), [0x01]);
    assert_eq!(varint(150), [0x96, 0x01]);
    assert_eq!(varint(300), [0xac, 0x02]);
    assert_eq!(key(1, WT_LEN), [0x0a]);
    assert_eq!(key(9, WT_LEN), [0x4a]);
    assert_eq!(key(2, WT_I64), [0x11]);
    assert_eq!(uvarint(SUM_TEMPORALITY, CUMULATIVE), [0x10, 0x02]);
    assert_eq!(
        kv("service.name", SERVICE),
        b"\x0a\x0cservice.name\x12\x10\x0a\x0env-stx-storage".to_vec()
    );
    assert_eq!(
        sfixed64(NDP_AS_INT, 7),
        [0x31, 7, 0, 0, 0, 0, 0, 0, 0].to_vec()
    );
    assert_eq!(
        double(NDP_AS_DOUBLE, 1.5),
        [0x21, 0, 0, 0, 0, 0, 0, 0xf8, 0x3f].to_vec()
    );
}

fn expected_golden() -> Vec<u8> {
    let resource = [
        ld(RES_ATTRIBUTES, &kv("service.name", SERVICE)),
        ld(RES_ATTRIBUTES, &kv("service.instance.id", INSTANCE)),
        ld(RES_ATTRIBUTES, &kv("nvstx.scope", "system")),
    ]
    .concat();
    let scope = string(IS_NAME, "nv-stx-telemetry");
    // Counter, integer: Sum{point{start, time, as_int}, cumulative, monotonic}; unit "" is the proto3 default (absent).
    let m_counter = [
        string(M_NAME, "nvstx_tel_spans_dropped_total"),
        string(M_DESCRIPTION, metrics::TEL_SPANS_DROPPED_TOTAL.help),
        ld(
            M_SUM,
            &[
                ld(
                    SUM_DATA_POINTS,
                    &[
                        fixed64(NDP_START, START),
                        fixed64(NDP_TIME, TIME),
                        sfixed64(NDP_AS_INT, 7),
                    ]
                    .concat(),
                ),
                uvarint(SUM_TEMPORALITY, CUMULATIVE),
                uvarint(SUM_MONOTONIC, 1),
            ]
            .concat(),
        ),
    ]
    .concat();
    // Counter, float, unit seconds; attributes in the registry row's order (dir, stage), not the sample's.
    let m_seconds = [
        string(M_NAME, "nvstx_io_stage_busy_seconds_total"),
        string(M_DESCRIPTION, metrics::IO_STAGE_BUSY_SECONDS_TOTAL.help),
        string(M_UNIT, "s"),
        ld(
            M_SUM,
            &[
                ld(
                    SUM_DATA_POINTS,
                    &[
                        fixed64(NDP_START, START),
                        fixed64(NDP_TIME, TIME),
                        double(NDP_AS_DOUBLE, 1.5),
                        ld(NDP_ATTRIBUTES, &kv("dir", "write")),
                        ld(NDP_ATTRIBUTES, &kv("stage", "ingest")),
                    ]
                    .concat(),
                ),
                uvarint(SUM_TEMPORALITY, CUMULATIVE),
                uvarint(SUM_MONOTONIC, 1),
            ]
            .concat(),
        ),
    ]
    .concat();
    // Gauge, unit bytes: a gauge point carries no start time (proto3 default 0, absent).
    let m_gauge = [
        string(M_NAME, "nvstx_md_outbox_bytes"),
        string(M_DESCRIPTION, metrics::MD_OUTBOX_BYTES.help),
        string(M_UNIT, "By"),
        ld(
            M_GAUGE,
            &ld(
                G_DATA_POINTS,
                &[fixed64(NDP_TIME, TIME), sfixed64(NDP_AS_INT, 4096)].concat(),
            ),
        ),
    ]
    .concat();
    // Histogram: count = 4, sum = 3.5, the 19 per-bucket counts as given, the 18 finite bounds, cumulative.
    let m_histogram = [
        string(M_NAME, "nvstx_md_list_page_seconds"),
        string(M_DESCRIPTION, metrics::MD_LIST_PAGE_SECONDS.help),
        string(M_UNIT, "s"),
        ld(
            M_HISTOGRAM,
            &[
                ld(
                    H_DATA_POINTS,
                    &[
                        fixed64(HDP_START, START),
                        fixed64(HDP_TIME, TIME),
                        fixed64(HDP_COUNT, 4),
                        double(HDP_SUM, 3.5),
                        packed_fixed64(HDP_BUCKET_COUNTS, &histogram_buckets()),
                        packed_double(HDP_EXPLICIT_BOUNDS, &LATENCY_V1_FINITE),
                        ld(HDP_ATTRIBUTES, &kv("cache", "warm")),
                        ld(HDP_ATTRIBUTES, &kv("acl", "open")),
                    ]
                    .concat(),
                ),
                uvarint(H_TEMPORALITY, CUMULATIVE),
            ]
            .concat(),
        ),
    ]
    .concat();
    let scope_metrics = [
        ld(SM_SCOPE, &scope),
        ld(SM_METRICS, &m_counter),
        ld(SM_METRICS, &m_seconds),
        ld(SM_METRICS, &m_gauge),
        ld(SM_METRICS, &m_histogram),
    ]
    .concat();
    let resource_metrics = [
        ld(RM_RESOURCE, &resource),
        ld(RM_SCOPE_METRICS, &scope_metrics),
    ]
    .concat();
    ld(REQ_RESOURCE_METRICS, &resource_metrics)
}

/// (a) The encoder's bytes equal the request assembled from the wire rules, byte for byte.
#[test]
fn otlp_v1_golden_bytes_from_wire_rules() {
    assert_eq!(
        metrics::MD_LIST_PAGE_SECONDS.buckets.len(),
        LATENCY_V1_FINITE.len() + 1
    );
    let families = golden_families();
    let got = otlp::encode(&snapshot(&families)).unwrap();
    let want = expected_golden();
    if got != want {
        let at = got
            .iter()
            .zip(&want)
            .position(|(a, b)| a != b)
            .unwrap_or(got.len().min(want.len()));
        panic!(
            "encoded {} bytes, expected {}; first difference at byte {at}",
            got.len(),
            want.len()
        );
    }
}

/// A collector's response, from hand-assembled bytes: an absent or empty `partial_success` is 0, a count is read, a
/// negative count and a malformed body are refused.
#[test]
fn otlp_v1_response_rejected_points() {
    assert_eq!(rejected_data_points(&[]), Ok(0));
    assert_eq!(rejected_data_points(&ld(RESP_PARTIAL_SUCCESS, &[])), Ok(0));
    let five = ld(RESP_PARTIAL_SUCCESS, &uvarint(PS_REJECTED_DATA_POINTS, 5));
    assert_eq!(rejected_data_points(&five), Ok(5));
    // int64 -1 is the ten-byte varint of u64::MAX
    let minus_one = ld(
        RESP_PARTIAL_SUCCESS,
        &uvarint(PS_REJECTED_DATA_POINTS, u64::MAX),
    );
    assert_eq!(
        rejected_data_points(&minus_one),
        Err(ResponseError::NegativeRejected)
    );
    // a length prefix longer than the body
    assert_eq!(
        rejected_data_points(&[0x0a, 0x05, 0x08]),
        Err(ResponseError::Malformed)
    );
    // collector text in error_message (2) is skipped, never an error
    let with_text = ld(
        RESP_PARTIAL_SUCCESS,
        &[uvarint(PS_REJECTED_DATA_POINTS, 2), string(2, "dropped")].concat(),
    );
    assert_eq!(rejected_data_points(&with_text), Ok(2));
}

// ---------------------------------------------------------------------------------------------------------------
// (b) prost tags against the vendored .proto text
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct PField {
    name: String,
    number: u64,
    ty: String,
    label: &'static str,
    oneof: Option<String>,
}

#[derive(Debug, Default)]
struct ProtoModel {
    messages: BTreeMap<String, Vec<PField>>,
    enums: BTreeMap<String, Vec<(String, i64)>>,
}

impl ProtoModel {
    fn field(&self, message: &str, name: &str) -> &PField {
        self.messages[message]
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("{message}.{name} not in the vendored .proto"))
    }
}

fn proto_tokens(text: &str) -> Vec<String> {
    let mut out = vec![];
    for line in text.lines() {
        let mut cur = String::new();
        let mut in_str = false;
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            if in_str {
                cur.push(c);
                if c == '"' {
                    in_str = false;
                    out.push(std::mem::take(&mut cur));
                }
                continue;
            }
            match c {
                '/' if chars.peek() == Some(&'/') => break,
                '"' => {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                    cur.push(c);
                    in_str = true;
                }
                '{' | '}' | ';' | '=' | '(' | ')' | '[' | ']' | ',' | '<' | '>' => {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                    out.push(c.to_string());
                }
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(c),
            }
        }
        assert!(!in_str, "unterminated string in {line:?}");
        if !cur.is_empty() {
            out.push(cur);
        }
    }
    out
}

enum Ctx {
    Message(String),
    Enum(String),
    Oneof(String),
}

fn parse_proto(text: &str, m: &mut ProtoModel) {
    let t = proto_tokens(text);
    let mut stack: Vec<Ctx> = vec![];
    let mut i = 0;
    let skip_to = |i: &mut usize, what: &str| {
        while t[*i] != what {
            *i += 1;
        }
        *i += 1;
    };
    while i < t.len() {
        match t[i].as_str() {
            "syntax" | "package" | "import" | "option" | "reserved" => skip_to(&mut i, ";"),
            "service" => {
                // skip the balanced block
                skip_to(&mut i, "{");
                let mut depth = 1;
                while depth > 0 {
                    match t[i].as_str() {
                        "{" => depth += 1,
                        "}" => depth -= 1,
                        _ => {}
                    }
                    i += 1;
                }
            }
            "message" | "enum" => {
                let parent = stack.iter().rev().find_map(|c| match c {
                    Ctx::Message(n) => Some(n.clone()),
                    _ => None,
                });
                let name = match parent {
                    Some(p) => format!("{p}.{}", t[i + 1]),
                    None => t[i + 1].clone(),
                };
                assert_eq!(t[i + 2], "{", "{name}");
                if t[i] == "message" {
                    assert!(
                        m.messages.insert(name.clone(), vec![]).is_none(),
                        "message {name} defined twice"
                    );
                    stack.push(Ctx::Message(name));
                } else {
                    assert!(
                        m.enums.insert(name.clone(), vec![]).is_none(),
                        "enum {name} defined twice"
                    );
                    stack.push(Ctx::Enum(name));
                }
                i += 3;
            }
            "oneof" => {
                assert_eq!(t[i + 2], "{");
                stack.push(Ctx::Oneof(t[i + 1].clone()));
                i += 3;
            }
            "}" => {
                stack.pop().expect("balanced braces");
                i += 1;
            }
            _ => match stack.last() {
                Some(Ctx::Enum(e)) => {
                    assert_eq!(t[i + 1], "=", "enum {e} value {}", t[i]);
                    let n: i64 = t[i + 2].parse().expect("enum number");
                    m.enums.get_mut(e).unwrap().push((t[i].clone(), n));
                    skip_to(&mut i, ";");
                }
                Some(Ctx::Message(_)) | Some(Ctx::Oneof(_)) => {
                    let label = match t[i].as_str() {
                        "repeated" => "repeated",
                        "optional" => "optional",
                        _ => "",
                    };
                    if !label.is_empty() {
                        i += 1;
                    }
                    let (ty, name) = (t[i].clone(), t[i + 1].clone());
                    assert_eq!(t[i + 2], "=", "field {name}");
                    let number: u64 = t[i + 3].parse().expect("field number");
                    let oneof = match stack.last() {
                        Some(Ctx::Oneof(o)) => Some(o.clone()),
                        _ => None,
                    };
                    let msg = stack
                        .iter()
                        .rev()
                        .find_map(|c| match c {
                            Ctx::Message(n) => Some(n.clone()),
                            _ => None,
                        })
                        .unwrap();
                    m.messages.get_mut(&msg).unwrap().push(PField {
                        name,
                        number,
                        ty,
                        label,
                        oneof,
                    });
                    skip_to(&mut i, ";");
                }
                None => panic!("unexpected top-level token {:?}", t[i]),
            },
        }
    }
    assert!(stack.is_empty(), "unbalanced braces");
}

fn vendored_model() -> ProtoModel {
    let mut m = ProtoModel::default();
    for f in PROTO_FILES {
        parse_proto(&read_proto(f), &mut m);
    }
    m
}

/// A `#[prost(...)]` attribute and the item it annotates.
#[derive(Debug, Clone)]
struct RItem {
    /// `message`, `string`, `bytes = "vec"`, `enumeration = "X"`, `oneof = "m::E"`, `fixed64`, ...
    kind: String,
    /// `""`, `optional` or `repeated`.
    label: String,
    tags: Vec<u64>,
    /// The field name, or the variant name of a oneof enum.
    name: String,
    /// The Rust type text.
    ty: String,
}

#[derive(Debug, Default)]
struct RustModel {
    structs: BTreeMap<String, Vec<RItem>>,
    /// `module::Enum` → variants.
    oneofs: BTreeMap<String, Vec<RItem>>,
    /// enumeration name → (variant, value).
    enums: BTreeMap<String, Vec<(String, i64)>>,
}

fn split_attr(inner: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut in_str = false;
    for c in inner.chars() {
        match c {
            '"' => {
                in_str = !in_str;
                cur.push(c);
            }
            ',' if !in_str => out.push(std::mem::take(&mut cur).trim().to_owned()),
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_owned());
    }
    out
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches('"')
}

fn parse_rust(src: &str) -> RustModel {
    let start = src.find("pub mod proto {").expect("the proto module");
    let body = &src[start..];
    let mut m = RustModel::default();
    let mut module: Option<String> = None;
    // (kind of container, name): "struct", "oneof" or "enum"
    let mut container: Option<(&'static str, String)> = None;
    let mut last_derive = String::new();
    let mut pending: Option<(String, String, Vec<u64>)> = None;
    let mut depth = 0_i32;
    for raw in body.lines() {
        let line = raw.trim();
        if line.starts_with("///") || line.is_empty() {
            continue;
        }
        if line.starts_with("#[derive(") {
            last_derive = line.to_owned();
            continue;
        }
        if line.starts_with("#[repr(") {
            continue;
        }
        if let Some(inner) = line
            .strip_prefix("#[prost(")
            .and_then(|l| l.strip_suffix(")]"))
        {
            let items = split_attr(inner);
            let mut kind = items[0].clone();
            let mut label = String::new();
            let mut tags = vec![];
            for it in &items[1..] {
                if it == "optional" || it == "repeated" {
                    label = it.clone();
                } else if let Some(v) = it.strip_prefix("tags =") {
                    tags = unquote(v)
                        .split(',')
                        .map(|n| n.trim().parse().unwrap())
                        .collect();
                } else if let Some(v) = it.strip_prefix("tag =") {
                    tags = vec![unquote(v).parse().unwrap()];
                } else {
                    panic!("unknown prost attribute item {it:?}");
                }
            }
            kind = kind.split_whitespace().collect::<Vec<_>>().join(" ");
            pending = Some((kind, label, tags));
            continue;
        }
        if let Some(rest) = line.strip_prefix("pub mod ") {
            let name = rest.trim_end_matches(" {").to_owned();
            if name != "proto" {
                module = Some(name);
            }
            depth += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix("pub struct ") {
            container = Some(("struct", rest.trim_end_matches(" {").to_owned()));
            m.structs
                .insert(rest.trim_end_matches(" {").to_owned(), vec![]);
            depth += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix("pub enum ") {
            let name = rest.trim_end_matches(" {").to_owned();
            if last_derive.contains("::prost::Oneof") {
                let full = format!(
                    "{}::{name}",
                    module.clone().expect("a oneof lives in a module")
                );
                m.oneofs.insert(full.clone(), vec![]);
                container = Some(("oneof", full));
            } else if last_derive.contains("::prost::Enumeration") {
                m.enums.insert(name.clone(), vec![]);
                container = Some(("enum", name));
            } else {
                panic!("enum {name} without a prost derive");
            }
            depth += 1;
            continue;
        }
        if line == "}" {
            depth -= 1;
            if container.is_some() {
                container = None;
            } else {
                module = None;
            }
            if depth == 0 {
                break;
            }
            continue;
        }
        match &container {
            Some(("struct", s)) => {
                let (kind, label, tags) = pending.take().expect("a field has a prost attribute");
                let decl = line.strip_prefix("pub ").expect("a pub field");
                let (name, ty) = decl.split_once(':').expect("name: type");
                m.structs.get_mut(s).unwrap().push(RItem {
                    kind,
                    label,
                    tags,
                    name: name.trim().to_owned(),
                    ty: ty.trim().trim_end_matches(',').to_owned(),
                });
            }
            Some(("oneof", o)) => {
                let (kind, label, tags) = pending.take().expect("a variant has a prost attribute");
                let (name, ty) = line.split_once('(').expect("Variant(Type)");
                m.oneofs.get_mut(o).unwrap().push(RItem {
                    kind,
                    label,
                    tags,
                    name: name.to_owned(),
                    ty: ty.trim_end_matches("),").to_owned(),
                });
            }
            Some(("enum", e)) => {
                let (name, n) = line.split_once('=').expect("Variant = N");
                m.enums.get_mut(e).unwrap().push((
                    name.trim().to_owned(),
                    n.trim().trim_end_matches(',').parse().unwrap(),
                ));
            }
            _ => panic!("unexpected line in the proto module: {line:?}"),
        }
    }
    m
}

fn snake(camel: &str) -> String {
    let mut out = String::new();
    for (i, c) in camel.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn camel(snake: &str) -> String {
    snake
        .split('_')
        .map(|w| {
            let mut c = w.chars();
            match c.next() {
                Some(f) => f.to_ascii_uppercase().to_string() + &c.as_str().to_ascii_lowercase(),
                None => String::new(),
            }
        })
        .collect()
}

const SCALARS: [&str; 15] = [
    "double", "float", "int32", "int64", "uint32", "uint64", "sint32", "sint64", "fixed32",
    "fixed64", "sfixed32", "sfixed64", "bool", "string", "bytes",
];

/// Checks one Rust item against its upstream field; `in_oneof` items carry no label.
fn check_item(
    owner: &str,
    r: &RItem,
    p: &PField,
    pm: &ProtoModel,
    in_oneof: bool,
    errs: &mut Vec<String>,
) {
    let at = format!("{owner}.{}", p.name);
    if r.tags != [p.number] {
        errs.push(format!("{at}: tag {:?}, upstream {}", r.tags, p.number));
    }
    let pt = p.ty.rsplit('.').next().unwrap();
    let want_label = if in_oneof { "" } else { p.label };
    if SCALARS.contains(&pt) {
        let want_kind = if pt == "bytes" {
            "bytes = \"vec\"".to_owned()
        } else {
            pt.to_owned()
        };
        if r.kind != want_kind {
            errs.push(format!("{at}: kind {}, upstream {pt}", r.kind));
        }
        if r.label != want_label {
            errs.push(format!(
                "{at}: label {:?}, upstream {want_label:?}",
                r.label
            ));
        }
    } else if pm.enums.contains_key(pt) {
        if r.kind != format!("enumeration = \"{pt}\"") {
            errs.push(format!("{at}: kind {}, upstream enum {pt}", r.kind));
        }
        if r.label != want_label {
            errs.push(format!(
                "{at}: label {:?}, upstream {want_label:?}",
                r.label
            ));
        }
    } else {
        assert!(pm.messages.contains_key(pt), "{at}: unknown type {pt}");
        if r.kind != "message" {
            errs.push(format!("{at}: kind {}, upstream message {pt}", r.kind));
        }
        let want = match (in_oneof, p.label) {
            (true, _) => "",
            (false, "repeated") => "repeated",
            (false, _) => "optional",
        };
        if r.label != want {
            errs.push(format!("{at}: label {:?}, upstream {want:?}", r.label));
        }
        let names: Vec<&str> =
            r.ty.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .collect();
        if !names.contains(&pt) {
            errs.push(format!("{at}: Rust type {} is not {pt}", r.ty));
        }
    }
}

/// Every check of (b); returns the findings and the number of items checked.
fn tag_findings(src: &str, pm: &ProtoModel) -> (Vec<String>, usize) {
    let rm = parse_rust(src);
    let mut errs = vec![];
    let mut checked = 0;
    for (s, items) in &rm.structs {
        let Some(pfields) = pm.messages.get(s) else {
            errs.push(format!("{s}: no such upstream message"));
            continue;
        };
        for r in items {
            if let Some(o) = r.kind.strip_prefix("oneof = ") {
                let o = unquote(o);
                let Some(variants) = rm.oneofs.get(o) else {
                    errs.push(format!("{s}.{}: oneof {o} not declared", r.name));
                    continue;
                };
                if o != format!("{}::{}", snake(s), camel(&r.name)) {
                    errs.push(format!("{s}.{}: oneof path {o}", r.name));
                }
                let mut vtags: Vec<u64> = variants.iter().flat_map(|v| v.tags.clone()).collect();
                vtags.sort_unstable();
                let mut ftags = r.tags.clone();
                ftags.sort_unstable();
                if vtags != ftags {
                    errs.push(format!(
                        "{s}.{}: tags {ftags:?}, variants {vtags:?}",
                        r.name
                    ));
                }
                for v in variants {
                    let fname = snake(&v.name);
                    match pfields
                        .iter()
                        .find(|p| p.name == fname && p.oneof.as_deref() == Some(r.name.as_str()))
                    {
                        Some(p) => check_item(s, v, p, pm, true, &mut errs),
                        None => errs.push(format!(
                            "{s}.{}: no upstream member {fname} of oneof {}",
                            v.name, r.name
                        )),
                    }
                    checked += 1;
                }
                continue;
            }
            match pfields.iter().find(|p| p.name == r.name) {
                Some(p) if p.oneof.is_none() => check_item(s, r, p, pm, false, &mut errs),
                Some(_) => errs.push(format!("{s}.{}: upstream field is in a oneof", r.name)),
                None => errs.push(format!("{s}.{}: no such upstream field", r.name)),
            }
            checked += 1;
        }
    }
    for (e, values) in &rm.enums {
        let Some(up) = pm.enums.get(e) else {
            errs.push(format!("enum {e}: no such upstream enum"));
            continue;
        };
        let prefix = format!("{}_", snake(e).to_ascii_uppercase());
        let want: BTreeSet<(String, i64)> = up
            .iter()
            .map(|(n, v)| (camel(n.strip_prefix(&prefix).unwrap_or(n)), *v))
            .collect();
        let got: BTreeSet<(String, i64)> = values.iter().cloned().collect();
        if want != got {
            errs.push(format!("enum {e}: {got:?}, upstream {want:?}"));
        }
        checked += values.len();
    }
    (errs, checked)
}

/// (b) Every prost tag, kind and label in `export::otlp::proto` is the vendored upstream field's; every oneof member
/// and enum value too; and the field numbers the golden test (a) uses are the upstream ones.
#[test]
fn otlp_v1_prost_tags_match_the_vendored_proto() {
    let pm = vendored_model();
    let (errs, checked) = tag_findings(&otlp_source(), &pm);
    assert!(errs.is_empty(), "{errs:#?}");
    // 15 structs with 37 fields or oneof variants, plus 3 enum values (a parse that read nothing would report nothing)
    assert_eq!(checked, 40, "items checked");

    let f = |m: &str, n: &str| pm.field(m, n).number;
    for (m, n, want) in [
        (
            "ExportMetricsServiceRequest",
            "resource_metrics",
            REQ_RESOURCE_METRICS,
        ),
        (
            "ExportMetricsServiceResponse",
            "partial_success",
            RESP_PARTIAL_SUCCESS,
        ),
        (
            "ExportMetricsPartialSuccess",
            "rejected_data_points",
            PS_REJECTED_DATA_POINTS,
        ),
        ("ResourceMetrics", "resource", RM_RESOURCE),
        ("ResourceMetrics", "scope_metrics", RM_SCOPE_METRICS),
        ("ScopeMetrics", "scope", SM_SCOPE),
        ("ScopeMetrics", "metrics", SM_METRICS),
        ("Metric", "name", M_NAME),
        ("Metric", "description", M_DESCRIPTION),
        ("Metric", "unit", M_UNIT),
        ("Metric", "gauge", M_GAUGE),
        ("Metric", "sum", M_SUM),
        ("Metric", "histogram", M_HISTOGRAM),
        ("Gauge", "data_points", G_DATA_POINTS),
        ("Sum", "data_points", SUM_DATA_POINTS),
        ("Sum", "aggregation_temporality", SUM_TEMPORALITY),
        ("Sum", "is_monotonic", SUM_MONOTONIC),
        ("Histogram", "data_points", H_DATA_POINTS),
        ("Histogram", "aggregation_temporality", H_TEMPORALITY),
        ("NumberDataPoint", "start_time_unix_nano", NDP_START),
        ("NumberDataPoint", "time_unix_nano", NDP_TIME),
        ("NumberDataPoint", "as_double", NDP_AS_DOUBLE),
        ("NumberDataPoint", "as_int", NDP_AS_INT),
        ("NumberDataPoint", "attributes", NDP_ATTRIBUTES),
        ("HistogramDataPoint", "start_time_unix_nano", HDP_START),
        ("HistogramDataPoint", "time_unix_nano", HDP_TIME),
        ("HistogramDataPoint", "count", HDP_COUNT),
        ("HistogramDataPoint", "sum", HDP_SUM),
        ("HistogramDataPoint", "bucket_counts", HDP_BUCKET_COUNTS),
        ("HistogramDataPoint", "explicit_bounds", HDP_EXPLICIT_BOUNDS),
        ("HistogramDataPoint", "attributes", HDP_ATTRIBUTES),
        ("Resource", "attributes", RES_ATTRIBUTES),
        ("KeyValue", "key", KV_KEY),
        ("KeyValue", "value", KV_VALUE),
        ("AnyValue", "string_value", AV_STRING),
        ("InstrumentationScope", "name", IS_NAME),
    ] {
        assert_eq!(f(m, n), want, "{m}.{n}");
    }
    // the wire types the golden uses for the time and count fields
    for (m, n, ty) in [
        ("NumberDataPoint", "start_time_unix_nano", "fixed64"),
        ("NumberDataPoint", "as_int", "sfixed64"),
        ("HistogramDataPoint", "bucket_counts", "fixed64"),
        ("HistogramDataPoint", "explicit_bounds", "double"),
        ("HistogramDataPoint", "sum", "double"),
    ] {
        assert_eq!(pm.field(m, n).ty, ty, "{m}.{n}");
    }
    let temporality = &pm.enums["AggregationTemporality"];
    assert!(temporality.contains(&(
        "AGGREGATION_TEMPORALITY_CUMULATIVE".to_owned(),
        CUMULATIVE as i64
    )));
}

/// The tag check can fail: a mutated tag, a wrong kind and a wrong label in the source text are each reported.
#[test]
fn otlp_v1_tag_check_can_fail() {
    let pm = vendored_model();
    let src = otlp_source();
    for (from, to) in [
        (
            "#[prost(bool, tag = \"3\")]\n        pub is_monotonic",
            "#[prost(bool, tag = \"4\")]\n        pub is_monotonic",
        ),
        (
            "#[prost(fixed64, tag = \"4\")]\n        pub count",
            "#[prost(uint64, tag = \"4\")]\n        pub count",
        ),
        (
            "#[prost(fixed64, repeated, tag = \"6\")]",
            "#[prost(fixed64, tag = \"6\")]",
        ),
        (
            "#[prost(sfixed64, tag = \"6\")]",
            "#[prost(sfixed64, tag = \"5\")]",
        ),
        ("Cumulative = 2,", "Cumulative = 1,"),
    ] {
        assert!(src.contains(from), "mutation source {from:?} is in otlp.rs");
        let (errs, _) = tag_findings(&src.replacen(from, to, 1), &pm);
        assert!(!errs.is_empty(), "the mutation {to:?} was not reported");
    }
}

/// The source header names the vendored release; the vendored files are the recorded upstream bytes.
#[test]
fn otlp_v1_vendored_files_match_the_recorded_digests() {
    let header = otlp_source().lines().next().unwrap().to_owned();
    assert_eq!(
        header,
        format!(
            "// Written by hand from opentelemetry-proto {} ({})",
            otlp::UPSTREAM_TAG,
            otlp::UPSTREAM_COMMIT
        )
    );
    assert_eq!(otlp::UPSTREAM_COMMIT.len(), 40);
    let index = std::fs::read_to_string(vendor().join("INDEX.md")).unwrap();
    assert!(index.contains(otlp::UPSTREAM_COMMIT) && index.contains(otlp::UPSTREAM_TAG));
    assert!(index.contains("`Apache-2.0`"));
    let sums = std::fs::read_to_string(vendor().join("SHA256SUMS")).unwrap();
    let mut seen = BTreeSet::new();
    for line in sums.lines() {
        let (digest, rel) = line.split_once("  ").expect("sha256sum format");
        let bytes = std::fs::read(vendor().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
        let hex: String = d.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, digest, "{rel}");
        assert!(index.contains(digest), "{rel}: INDEX.md records {digest}");
        seen.insert(rel.to_owned());
    }
    let mut want: BTreeSet<String> = PROTO_FILES
        .iter()
        .map(|f| format!("{}/{f}", upstream_rel()))
        .collect();
    want.insert(format!("{}/LICENSE", upstream_rel()));
    assert_eq!(seen, want, "SHA256SUMS lists exactly the vendored files");
}

// ---------------------------------------------------------------------------------------------------------------
// (c) exclusion: nothing outside the system scope leaves
// ---------------------------------------------------------------------------------------------------------------

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// (c) A sample of a namespace scope, in a family the system scope also exports, refuses the whole request: no bytes
/// exist, so its namespace and value cannot appear. The same family with only its system sample encodes (paired
/// positive), and the namespace marker is not in those bytes.
#[test]
fn ct_tel_05_otlp_namespace_sample_never_encoded() {
    let marker = "ns_otlp_marker_7f3a";
    let mut families = golden_families();
    families.push(Family {
        desc: &metrics::STORAGE_LOGICAL_BYTES,
        samples: vec![
            sys(&[("state", "committed")], Value::Gauge(Number::U64(11))),
            sample(
                ExportScope::Namespace(marker.to_owned()),
                &[("state", "staging")],
                Value::Gauge(Number::U64(987_654_321)),
            ),
        ],
    });
    assert_eq!(
        otlp::encode(&snapshot(&families)),
        Err(EncodeError::Refused(RenderError::ForeignScope {
            metric: "nvstx_storage_logical_bytes"
        }))
    );
    families.last_mut().unwrap().samples.pop();
    let bytes = otlp::encode(&snapshot(&families)).unwrap();
    assert!(contains(&bytes, "nvstx_storage_logical_bytes"));
    assert!(contains(&bytes, "committed"));
    assert!(!contains(&bytes, marker));
    assert!(!contains(&bytes, "staging"));
    assert!(!bytes.windows(8).any(|w| w == 987_654_321_i64.to_le_bytes()));
}

/// (c) A namespace-only metric is refused even with no samples; a namespace scope sample of it too.
#[test]
fn ct_tel_05_otlp_namespace_only_metric_refused() {
    for samples in [
        vec![],
        vec![sample(
            ExportScope::Namespace("ns_1".to_owned()),
            &[("policy", "tenant-policy")],
            Value::Gauge(Number::F64(2.0)),
        )],
    ] {
        let families = [Family {
            desc: &metrics::BACKUP_RPO_LAG_SECONDS,
            samples,
        }];
        assert_eq!(
            otlp::encode(&snapshot(&families)),
            Err(EncodeError::Refused(RenderError::ScopeNotExported {
                metric: "nvstx_backup_rpo_lag_seconds"
            }))
        );
    }
    // paired positive: a system metric of the same shape (one gauge) encodes
    let ok = [Family {
        desc: &metrics::MD_SAFE_POINT_AGE_SECONDS,
        samples: vec![sys(&[], Value::Gauge(Number::F64(2.0)))],
    }];
    assert!(otlp::encode(&snapshot(&ok)).is_ok());
}

/// (c) A value the series budget would not admit (outside a closed enum, over 64 bytes) and a registry-wide key of the
/// namespace scope only are refused; an admitted value, a 64-byte interned value and `__overflow__` encode.
#[test]
fn ct_tel_05_otlp_unadmitted_label_refused() {
    let one = |desc: &'static MetricDesc, labels: &[(&'static str, &str)], v| {
        let families = [Family {
            desc,
            samples: vec![sys(labels, v)],
        }];
        otlp::encode(&snapshot(&families))
    };
    let object_key = "bucket-a/customer/object-key.bin";
    let r = one(
        &metrics::IO_STAGE_BYTES_TOTAL,
        &[("dir", "write"), ("stage", object_key)],
        Value::Counter(Number::U64(1)),
    );
    assert_eq!(
        r,
        Err(EncodeError::LabelNotAdmitted {
            metric: "nvstx_io_stage_bytes_total",
            key: "stage"
        })
    );
    for stage in ["ingest", "__overflow__"] {
        let b = one(
            &metrics::IO_STAGE_BYTES_TOTAL,
            &[("dir", "write"), ("stage", stage)],
            Value::Counter(Number::U64(1)),
        )
        .unwrap();
        assert!(contains(&b, stage));
    }
    let v64 = "s".repeat(64);
    let v65 = "s".repeat(65);
    assert!(
        one(
            &metrics::CORE_CPU_SECONDS_TOTAL,
            &[("service", &v64)],
            Value::Counter(Number::F64(0.5)),
        )
        .is_ok()
    );
    assert_eq!(
        one(
            &metrics::CORE_CPU_SECONDS_TOTAL,
            &[("service", &v65)],
            Value::Counter(Number::F64(0.5)),
        ),
        Err(EncodeError::LabelNotAdmitted {
            metric: "nvstx_core_cpu_seconds_total",
            key: "service"
        })
    );
    // A row that wrongly carries the namespace-only `bucket` key in the system scope (codegen refuses such a row; the
    // encoder refuses it on its own), and the same row without the key (paired positive).
    static WITH_BUCKET: MetricDesc = MetricDesc {
        name: "synthetic_bucket_bytes",
        help: "test row",
        ty: MetricType::Gauge,
        unit: Unit::Bytes,
        histogram_set: None,
        buckets: &[],
        labels: &[metrics::LABEL_BUCKET],
        scopes: &[ScopeClass::System],
        owner_seam: "SEAM-18",
        source_service: "test",
        todo_domain: false,
    };
    assert_eq!(
        one(
            &WITH_BUCKET,
            &[("bucket", "bk_customer")],
            Value::Gauge(Number::U64(1))
        ),
        Err(EncodeError::LabelNotAdmitted {
            metric: "synthetic_bucket_bytes",
            key: "bucket"
        })
    );
    let b = one(&WITH_BUCKET, &[], Value::Gauge(Number::U64(1))).unwrap();
    assert!(!contains(&b, "bk_customer"));
}

// ---------------------------------------------------------------------------------------------------------------
// Mapping rules beyond the golden
// ---------------------------------------------------------------------------------------------------------------

/// An `info` metric is a gauge of integer 1; a counter above `i64::MAX` goes as a double; a family without samples is
/// left out; the resource strings and the time order are checked.
#[test]
fn otlp_v1_mapping_edges() {
    const MODE: LabelDesc = LabelDesc {
        key: "mode",
        domain: LabelDomain::Enum(&["on", "off"]),
        registry_wide: false,
        scopes: &[],
        todo_domain: false,
    };
    static INFO: MetricDesc = MetricDesc {
        name: "synthetic_mode",
        help: "test row",
        ty: MetricType::Info,
        unit: Unit::Unitless,
        histogram_set: None,
        buckets: &[],
        labels: &[MODE],
        scopes: &[ScopeClass::System],
        owner_seam: "SEAM-18",
        source_service: "test",
        todo_domain: false,
    };
    let families = [
        Family {
            desc: &INFO,
            samples: vec![sys(&[("mode", "on")], Value::Info)],
        },
        Family {
            desc: &metrics::TEL_SPANS_DROPPED_TOTAL,
            samples: vec![sys(&[], Value::Counter(Number::U64(u64::MAX)))],
        },
        Family {
            desc: &metrics::MD_OUTBOX_BYTES,
            samples: vec![],
        },
    ];
    let info_point = [
        fixed64(NDP_TIME, TIME),
        sfixed64(NDP_AS_INT, 1),
        ld(NDP_ATTRIBUTES, &kv("mode", "on")),
    ]
    .concat();
    let info_metric = [
        string(M_NAME, "synthetic_mode"),
        string(M_DESCRIPTION, "test row"),
        ld(M_GAUGE, &ld(G_DATA_POINTS, &info_point)),
    ]
    .concat();
    let big_point = [
        fixed64(NDP_START, START),
        fixed64(NDP_TIME, TIME),
        double(NDP_AS_DOUBLE, u64::MAX as f64),
    ]
    .concat();
    let bytes = otlp::encode(&snapshot(&families)).unwrap();
    assert!(
        bytes
            .windows(info_metric.len())
            .any(|w| w == info_metric.as_slice())
    );
    assert!(
        bytes
            .windows(big_point.len())
            .any(|w| w == big_point.as_slice())
    );
    assert!(!contains(&bytes, "nvstx_md_outbox_bytes"));

    let mut s = snapshot(&families);
    s.service_name = "";
    assert_eq!(
        otlp::encode(&s),
        Err(EncodeError::ResourceAttribute {
            key: "service.name"
        })
    );
    let long = "i".repeat(65);
    let mut s = snapshot(&families);
    s.service_instance_id = &long;
    assert_eq!(
        otlp::encode(&s),
        Err(EncodeError::ResourceAttribute {
            key: "service.instance.id"
        })
    );
    let mut s = snapshot(&families);
    s.start_time_unix_nano = TIME + 1;
    assert_eq!(otlp::encode(&s), Err(EncodeError::StartAfterTime));
    // start == time is a valid (just started) epoch
    let mut s = snapshot(&families);
    s.start_time_unix_nano = TIME;
    assert!(otlp::encode(&s).is_ok());
}

// ---------------------------------------------------------------------------------------------------------------
// (d) round trip: consistency only
// ---------------------------------------------------------------------------------------------------------------

/// (d) CONSISTENCY CHECK ONLY (same prost structs as the encoder): the encoded request decodes to the expected shape,
/// cumulative temporality, the producer epoch and the resource attributes.
#[test]
fn otlp_v1_decode_round_trip_consistency_only() {
    use proto::metric::Data;
    let families = golden_families();
    let bytes = otlp::encode(&snapshot(&families)).unwrap();
    let req = proto::ExportMetricsServiceRequest::decode(bytes.as_slice()).unwrap();
    assert_eq!(req, otlp::request(&snapshot(&families)).unwrap());
    assert_eq!(req.resource_metrics.len(), 1);
    let rm = &req.resource_metrics[0];
    let attrs: Vec<(String, String)> = rm
        .resource
        .as_ref()
        .unwrap()
        .attributes
        .iter()
        .map(|kv| {
            let v = match kv.value.as_ref().unwrap().value.as_ref().unwrap() {
                proto::any_value::Value::StringValue(s) => s.clone(),
            };
            (kv.key.clone(), v)
        })
        .collect();
    assert_eq!(
        attrs,
        [
            ("service.name".to_owned(), SERVICE.to_owned()),
            ("service.instance.id".to_owned(), INSTANCE.to_owned()),
            ("nvstx.scope".to_owned(), "system".to_owned()),
        ]
    );
    let ms = &rm.scope_metrics[0].metrics;
    assert_eq!(ms.len(), 4);
    let cumulative = proto::AggregationTemporality::Cumulative as i32;
    for m in ms {
        match m.data.as_ref().unwrap() {
            Data::Sum(s) => {
                assert_eq!(s.aggregation_temporality, cumulative);
                assert!(s.is_monotonic);
                assert!(
                    s.data_points
                        .iter()
                        .all(|p| p.start_time_unix_nano == START)
                );
            }
            Data::Histogram(h) => {
                assert_eq!(h.aggregation_temporality, cumulative);
                let p = &h.data_points[0];
                assert_eq!(p.start_time_unix_nano, START);
                assert_eq!(p.bucket_counts.len(), p.explicit_bounds.len() + 1);
                assert_eq!(p.count, p.bucket_counts.iter().sum::<u64>());
            }
            Data::Gauge(g) => {
                assert!(g.data_points.iter().all(|p| p.start_time_unix_nano == 0));
            }
        }
        let at_time = match m.data.as_ref().unwrap() {
            Data::Sum(s) => s.data_points.iter().all(|p| p.time_unix_nano == TIME),
            Data::Gauge(g) => g.data_points.iter().all(|p| p.time_unix_nano == TIME),
            Data::Histogram(h) => h.data_points.iter().all(|p| p.time_unix_nano == TIME),
        };
        assert!(at_time, "{}: every point at the snapshot time", m.name);
    }
}
