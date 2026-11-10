// Written by hand from opentelemetry-proto v1.11.1 (b3f75588eb23c5fca62264edd05d382de49beb1a)
//! OTLP export profile v1 for ONE node's system scope (SEAM-18 §3.29 row "OTLP profile v1"; S4.22 S2b; plan Q3,
//! rulings Q3 and Q14). The profile is `schemas/telemetry/otlp-export-profile.v1.md`; this module is its encoder.
//!
//! [`request`] turns the system-scope families that [`super::prometheus::render`] renders into one OTLP/HTTP protobuf
//! `ExportMetricsServiceRequest`, and [`encode`] gives its bytes:
//!
//! - one `ResourceMetrics` whose resource carries `service.name`, `service.instance.id` (caller-supplied strings; no
//!   `ProducerId` is minted until SEAM-02 0x00A0 has an issuer, Q14) and `nvstx.scope` = `system`;
//! - one `ScopeMetrics` with the instrumentation scope [`SCOPE_NAME`];
//! - a counter → `Sum`, monotonic, cumulative; a gauge → `Gauge`; an `info` metric → `Gauge` of integer value 1; a
//!   histogram → `Histogram`, cumulative, with the registry set's bounds (the final `+Inf` is implicit in OTLP) and its
//!   per-bucket counts unchanged (OTLP bucket counts are not cumulative);
//! - `start_time_unix_nano` = the producer epoch on every cumulative point (`Sum`, `Histogram`), so a restart shows as a
//!   reset; gauges carry only `time_unix_nano`;
//! - names and descriptions are the registry's, unchanged; attributes are the labels in the registry row's order.
//!
//! Only system-scope series leave (SEAM-18 INV-TEL-09, INV-TEL-10): a family the registry does not export in the system
//! class, a sample of any other scope, a label key that is not admitted in the system scope and a value the series
//! budget would not have admitted (outside a closed enum, or over 64 bytes, unless it is `__overflow__`) each refuse the
//! whole request, so no byte of it exists. Label values are plain `String`s: no `Redacted` or `NeverEmit` type has a
//! path into a [`super::prometheus::Sample`].
//!
//! Pure: no I/O, no clock, no connection. The exporter (CP-006, S2b-2) owns the HTTP request, TLS, retries and the
//! spool, and reads a collector's answer with [`rejected_data_points`].
//!
//! The messages in [`proto`] are derived with prost only (no prost-build, no protoc, no build script; the
//! `audit::proto` convention) and carry exactly the fields this profile sets or reads; every other upstream field is
//! left out, so a decoder sees it unset. `tests/otlp_profile_v1.rs` checks every `tag` against the vendored upstream
//! files under `vendor/opentelemetry/`.

use super::prometheus::{ExportScope, Family, Number, RenderError, Value, check};
use crate::metric::{MAX_LABEL_VALUE_BYTES, MetricDesc, MetricType, OVERFLOW, ScopeClass, Unit};
use prost::Message;

/// The upstream release the [`proto`] messages are written from.
pub const UPSTREAM_TAG: &str = "v1.11.1";
/// Its commit.
pub const UPSTREAM_COMMIT: &str = "b3f75588eb23c5fca62264edd05d382de49beb1a";
/// The request path of profile v1.
pub const PATH: &str = "/v1/metrics";
/// The request and response content type of profile v1.
pub const CONTENT_TYPE: &str = "application/x-protobuf";
/// The instrumentation scope name of every request.
pub const SCOPE_NAME: &str = "nv-stx-telemetry";
/// The resource attribute naming the export scope.
pub const SCOPE_ATTRIBUTE: &str = "nvstx.scope";
/// Its value in this profile.
pub const SYSTEM_SCOPE: &str = "system";

/// The hand-written prost mirror of the upstream messages profile v1 uses (packages
/// `opentelemetry.proto.collector.metrics.v1`, `.metrics.v1`, `.resource.v1` and `.common.v1`).
pub mod proto {
    /// `ExportMetricsServiceRequest` (collector/metrics/v1).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct ExportMetricsServiceRequest {
        /// 1.
        #[prost(message, repeated, tag = "1")]
        pub resource_metrics: Vec<ResourceMetrics>,
    }

    /// `ExportMetricsServiceResponse` (collector/metrics/v1).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct ExportMetricsServiceResponse {
        /// 1.
        #[prost(message, optional, tag = "1")]
        pub partial_success: Option<ExportMetricsPartialSuccess>,
    }

    /// `ExportMetricsPartialSuccess` (collector/metrics/v1). `error_message` (2) is collector text and is not read.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct ExportMetricsPartialSuccess {
        /// 1.
        #[prost(int64, tag = "1")]
        pub rejected_data_points: i64,
    }

    /// `ResourceMetrics` (metrics/v1).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct ResourceMetrics {
        /// 1.
        #[prost(message, optional, tag = "1")]
        pub resource: Option<Resource>,
        /// 2.
        #[prost(message, repeated, tag = "2")]
        pub scope_metrics: Vec<ScopeMetrics>,
    }

    /// `Resource` (resource/v1).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct Resource {
        /// 1.
        #[prost(message, repeated, tag = "1")]
        pub attributes: Vec<KeyValue>,
    }

    /// `ScopeMetrics` (metrics/v1).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct ScopeMetrics {
        /// 1.
        #[prost(message, optional, tag = "1")]
        pub scope: Option<InstrumentationScope>,
        /// 2.
        #[prost(message, repeated, tag = "2")]
        pub metrics: Vec<Metric>,
    }

    /// `InstrumentationScope` (common/v1).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct InstrumentationScope {
        /// 1.
        #[prost(string, tag = "1")]
        pub name: String,
        /// 2.
        #[prost(string, tag = "2")]
        pub version: String,
    }

    /// `KeyValue` (common/v1).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct KeyValue {
        /// 1.
        #[prost(string, tag = "1")]
        pub key: String,
        /// 2.
        #[prost(message, optional, tag = "2")]
        pub value: Option<AnyValue>,
    }

    /// `AnyValue` (common/v1): only `string_value` is used.
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct AnyValue {
        /// The `value` oneof.
        #[prost(oneof = "any_value::Value", tags = "1")]
        pub value: Option<any_value::Value>,
    }

    /// The `AnyValue.value` oneof.
    pub mod any_value {
        /// `value`.
        #[derive(Clone, PartialEq, ::prost::Oneof)]
        pub enum Value {
            /// 1.
            #[prost(string, tag = "1")]
            StringValue(String),
        }
    }

    /// `Metric` (metrics/v1).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct Metric {
        /// 1.
        #[prost(string, tag = "1")]
        pub name: String,
        /// 2.
        #[prost(string, tag = "2")]
        pub description: String,
        /// 3.
        #[prost(string, tag = "3")]
        pub unit: String,
        /// The `data` oneof: gauge, sum or histogram.
        #[prost(oneof = "metric::Data", tags = "5, 7, 9")]
        pub data: Option<metric::Data>,
    }

    /// The `Metric.data` oneof.
    pub mod metric {
        /// `data`.
        #[derive(Clone, PartialEq, ::prost::Oneof)]
        pub enum Data {
            /// 5.
            #[prost(message, tag = "5")]
            Gauge(super::Gauge),
            /// 7.
            #[prost(message, tag = "7")]
            Sum(super::Sum),
            /// 9.
            #[prost(message, tag = "9")]
            Histogram(super::Histogram),
        }
    }

    /// `Gauge` (metrics/v1).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct Gauge {
        /// 1.
        #[prost(message, repeated, tag = "1")]
        pub data_points: Vec<NumberDataPoint>,
    }

    /// `Sum` (metrics/v1).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct Sum {
        /// 1.
        #[prost(message, repeated, tag = "1")]
        pub data_points: Vec<NumberDataPoint>,
        /// 2: [`AggregationTemporality`].
        #[prost(enumeration = "AggregationTemporality", tag = "2")]
        pub aggregation_temporality: i32,
        /// 3.
        #[prost(bool, tag = "3")]
        pub is_monotonic: bool,
    }

    /// `Histogram` (metrics/v1).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct Histogram {
        /// 1.
        #[prost(message, repeated, tag = "1")]
        pub data_points: Vec<HistogramDataPoint>,
        /// 2: [`AggregationTemporality`].
        #[prost(enumeration = "AggregationTemporality", tag = "2")]
        pub aggregation_temporality: i32,
    }

    /// `AggregationTemporality` (metrics/v1).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
    #[repr(i32)]
    pub enum AggregationTemporality {
        /// `AGGREGATION_TEMPORALITY_UNSPECIFIED`.
        Unspecified = 0,
        /// `AGGREGATION_TEMPORALITY_DELTA`.
        Delta = 1,
        /// `AGGREGATION_TEMPORALITY_CUMULATIVE`.
        Cumulative = 2,
    }

    /// `NumberDataPoint` (metrics/v1).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct NumberDataPoint {
        /// 7.
        #[prost(message, repeated, tag = "7")]
        pub attributes: Vec<KeyValue>,
        /// 2.
        #[prost(fixed64, tag = "2")]
        pub start_time_unix_nano: u64,
        /// 3.
        #[prost(fixed64, tag = "3")]
        pub time_unix_nano: u64,
        /// The `value` oneof.
        #[prost(oneof = "number_data_point::Value", tags = "4, 6")]
        pub value: Option<number_data_point::Value>,
    }

    /// The `NumberDataPoint.value` oneof.
    pub mod number_data_point {
        /// `value`.
        #[derive(Clone, PartialEq, ::prost::Oneof)]
        pub enum Value {
            /// 4.
            #[prost(double, tag = "4")]
            AsDouble(f64),
            /// 6.
            #[prost(sfixed64, tag = "6")]
            AsInt(i64),
        }
    }

    /// `HistogramDataPoint` (metrics/v1).
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct HistogramDataPoint {
        /// 9.
        #[prost(message, repeated, tag = "9")]
        pub attributes: Vec<KeyValue>,
        /// 2.
        #[prost(fixed64, tag = "2")]
        pub start_time_unix_nano: u64,
        /// 3.
        #[prost(fixed64, tag = "3")]
        pub time_unix_nano: u64,
        /// 4.
        #[prost(fixed64, tag = "4")]
        pub count: u64,
        /// 5.
        #[prost(double, optional, tag = "5")]
        pub sum: Option<f64>,
        /// 6.
        #[prost(fixed64, repeated, tag = "6")]
        pub bucket_counts: Vec<u64>,
        /// 7.
        #[prost(double, repeated, tag = "7")]
        pub explicit_bounds: Vec<f64>,
    }
}

/// One node's system-scope snapshot, as the exporter hands it over.
#[derive(Clone, Debug, PartialEq)]
pub struct SystemSnapshot<'a> {
    /// `service.name`: the emitting service (for example `nv-stx-storage`).
    pub service_name: &'a str,
    /// `service.instance.id`: the producer's identity text (caller-supplied until `ProducerId` is minted, Q14).
    pub service_instance_id: &'a str,
    /// The producer epoch: the start of the cumulative series (the producer's start or boot), Unix nanoseconds.
    pub start_time_unix_nano: u64,
    /// The observation time of every point, Unix nanoseconds.
    pub time_unix_nano: u64,
    /// The families, each sample in [`ExportScope::System`].
    pub families: &'a [Family],
}

/// Why no request was built. No variant carries a label value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncodeError {
    /// A family or sample the system-scope rendering refuses (scope, undeclared or repeated key, value kind, bucket
    /// count), as [`super::prometheus::render`] refuses it.
    Refused(RenderError),
    /// A label the system scope does not admit: a registry-wide key of other scopes only, or a value outside its
    /// closed enum or over [`MAX_LABEL_VALUE_BYTES`] that is not [`OVERFLOW`].
    LabelNotAdmitted {
        /// The metric.
        metric: &'static str,
        /// The key.
        key: &'static str,
    },
    /// A resource attribute that is empty or over [`MAX_LABEL_VALUE_BYTES`].
    ResourceAttribute {
        /// The attribute key.
        key: &'static str,
    },
    /// The producer epoch is after the observation time.
    StartAfterTime,
    /// A histogram row whose bounds do not end in `+Inf`.
    BucketSet {
        /// The metric.
        metric: &'static str,
    },
}

/// Why a collector's response body was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseError {
    /// Not an `ExportMetricsServiceResponse`.
    Malformed,
    /// `rejected_data_points` is negative.
    NegativeRejected,
}

fn unit(u: Unit) -> &'static str {
    // UCUM, as OTLP's `unit` field asks: a count and a unitless level carry none, so a collector adds no suffix.
    match u {
        Unit::Seconds => "s",
        Unit::Bytes => "By",
        Unit::Ratio => "1",
        Unit::Count | Unit::Unitless => "",
    }
}

fn string_kv(key: &str, value: &str) -> proto::KeyValue {
    proto::KeyValue {
        key: key.to_owned(),
        value: Some(proto::AnyValue {
            value: Some(proto::any_value::Value::StringValue(value.to_owned())),
        }),
    }
}

fn resource_value(key: &'static str, v: &str) -> Result<(), EncodeError> {
    if v.is_empty() || v.len() > MAX_LABEL_VALUE_BYTES {
        return Err(EncodeError::ResourceAttribute { key });
    }
    Ok(())
}

// SEAM-18 INV-TEL-10: a label value leaves the system scope only as the series budget admits it (a closed enum's
// value, at most 64 bytes, or __overflow__), under a key the system scope admits.
fn admitted(d: &'static MetricDesc, labels: &[(&'static str, String)]) -> Result<(), EncodeError> {
    for (k, v) in labels {
        let Some(l) = d.label(k) else {
            return Err(EncodeError::Refused(RenderError::UndeclaredLabel {
                metric: d.name,
                key: k,
            }));
        };
        let key_ok = !l.registry_wide || l.scopes.contains(&ScopeClass::System);
        let value_ok = v == OVERFLOW || (v.len() <= MAX_LABEL_VALUE_BYTES && l.admits(v));
        if !key_ok || !value_ok {
            return Err(EncodeError::LabelNotAdmitted {
                metric: d.name,
                key: l.key,
            });
        }
    }
    Ok(())
}

/// The attributes of a sample of `d`, in the registry row's order.
fn attributes(d: &MetricDesc, labels: &[(&'static str, String)]) -> Vec<proto::KeyValue> {
    d.labels
        .iter()
        .filter_map(|l| labels.iter().find(|(k, _)| *k == l.key))
        .map(|(k, v)| string_kv(k, v))
        .collect()
}

fn number(n: Number) -> proto::number_data_point::Value {
    use proto::number_data_point::Value as V;
    match n {
        // sfixed64 holds every count up to i64::MAX; a larger one goes as a double (monotonic, not exact).
        Number::U64(v) => i64::try_from(v).map_or(V::AsDouble(v as f64), V::AsInt),
        Number::F64(v) => V::AsDouble(v),
    }
}

fn metric(s: &SystemSnapshot<'_>, f: &Family) -> Result<proto::Metric, EncodeError> {
    use proto::metric::Data;
    let d = f.desc;
    // SEAM-18 INV-TEL-16: cumulative from the producer epoch, so a collector sees a restart as a reset, never a spike.
    let cumulative = proto::AggregationTemporality::Cumulative as i32;
    let point = |labels: &[(&'static str, String)],
                 start: u64,
                 v: proto::number_data_point::Value| proto::NumberDataPoint {
        attributes: attributes(d, labels),
        start_time_unix_nano: start,
        time_unix_nano: s.time_unix_nano,
        value: Some(v),
    };
    let data = match d.ty {
        MetricType::Counter => Data::Sum(proto::Sum {
            data_points: f
                .samples
                .iter()
                .filter_map(|x| match x.value {
                    Value::Counter(n) => Some(point(&x.labels, s.start_time_unix_nano, number(n))),
                    _ => None,
                })
                .collect(),
            aggregation_temporality: cumulative,
            is_monotonic: true,
        }),
        MetricType::Gauge | MetricType::Info => Data::Gauge(proto::Gauge {
            data_points: f
                .samples
                .iter()
                .filter_map(|x| match x.value {
                    Value::Gauge(n) => Some(point(&x.labels, 0, number(n))),
                    Value::Info => Some(point(
                        &x.labels,
                        0,
                        proto::number_data_point::Value::AsInt(1),
                    )),
                    _ => None,
                })
                .collect(),
        }),
        MetricType::Histogram => {
            let bounds = match d.buckets.split_last() {
                Some((last, finite)) if last.is_infinite() && last.is_sign_positive() => {
                    finite.to_vec()
                }
                _ => return Err(EncodeError::BucketSet { metric: d.name }),
            };
            Data::Histogram(proto::Histogram {
                data_points: f
                    .samples
                    .iter()
                    .filter_map(|x| match &x.value {
                        Value::Histogram { buckets, sum } => Some(proto::HistogramDataPoint {
                            attributes: attributes(d, &x.labels),
                            start_time_unix_nano: s.start_time_unix_nano,
                            time_unix_nano: s.time_unix_nano,
                            count: buckets.iter().fold(0_u64, |a, c| a.saturating_add(*c)),
                            sum: Some(*sum),
                            bucket_counts: buckets.clone(),
                            explicit_bounds: bounds.clone(),
                        }),
                        _ => None,
                    })
                    .collect(),
                aggregation_temporality: cumulative,
            })
        }
    };
    Ok(proto::Metric {
        name: d.name.to_owned(),
        description: d.help.to_owned(),
        unit: unit(d.unit).to_owned(),
        data: Some(data),
    })
}

/// Builds the profile-v1 request for `s`.
///
/// # Errors
/// [`EncodeError`] for the first family, sample, label or resource string that does not belong in a system-scope
/// export; the request is then refused as a whole.
pub fn request(s: &SystemSnapshot<'_>) -> Result<proto::ExportMetricsServiceRequest, EncodeError> {
    resource_value("service.name", s.service_name)?;
    resource_value("service.instance.id", s.service_instance_id)?;
    if s.start_time_unix_nano > s.time_unix_nano {
        return Err(EncodeError::StartAfterTime);
    }
    for f in s.families {
        // SEAM-18 INV-TEL-09: one scope per export; a family or sample outside the system scope is refused.
        check(&ExportScope::System, f).map_err(EncodeError::Refused)?;
        for x in &f.samples {
            admitted(f.desc, &x.labels)?;
        }
    }
    let mut metrics = Vec::with_capacity(s.families.len());
    for f in s.families.iter().filter(|f| !f.samples.is_empty()) {
        metrics.push(metric(s, f)?);
    }
    Ok(proto::ExportMetricsServiceRequest {
        resource_metrics: vec![proto::ResourceMetrics {
            resource: Some(proto::Resource {
                attributes: vec![
                    string_kv("service.name", s.service_name),
                    string_kv("service.instance.id", s.service_instance_id),
                    string_kv(SCOPE_ATTRIBUTE, SYSTEM_SCOPE),
                ],
            }),
            scope_metrics: vec![proto::ScopeMetrics {
                scope: Some(proto::InstrumentationScope {
                    name: SCOPE_NAME.to_owned(),
                    version: String::new(),
                }),
                metrics,
            }],
        }],
    })
}

/// The protobuf bytes of [`request`]`(s)`: the body of the profile-v1 `POST` [`PATH`].
///
/// # Errors
/// As [`request`].
pub fn encode(s: &SystemSnapshot<'_>) -> Result<Vec<u8>, EncodeError> {
    Ok(request(s)?.encode_to_vec())
}

/// The data points a collector's success response rejected (`partial_success.rejected_data_points`); the exporter
/// counts them as dropped. An empty body or an absent `partial_success` is 0.
///
/// # Errors
/// [`ResponseError`] when the body is not an `ExportMetricsServiceResponse` or the count is negative.
pub fn rejected_data_points(body: &[u8]) -> Result<u64, ResponseError> {
    let r =
        proto::ExportMetricsServiceResponse::decode(body).map_err(|_| ResponseError::Malformed)?;
    let n = r.partial_success.map_or(0, |p| p.rejected_data_points);
    u64::try_from(n).map_err(|_| ResponseError::NegativeRejected)
}
